// lib/hosting-stack.ts
//
// This stack builds the entire hosting layer:
//
//   S3 Bucket          — stores the static site files (private, no public URLs)
//   ACM Certificate    — TLS certificate for HTTPS on the custom domain
//   Lambda@Edge        — auth guard that runs at every CloudFront edge node
//   CloudFront         — CDN: delivers files globally, enforces HTTPS, routes /auth/callback
//   Route 53           — DNS A/AAAA records pointing the domain at CloudFront
//   IAM OIDC + Role    — lets GitHub Actions deploy without long-lived AWS keys

import * as path  from 'path';
import * as cdk   from 'aws-cdk-lib';
import * as s3    from 'aws-cdk-lib/aws-s3';
import * as cf    from 'aws-cdk-lib/aws-cloudfront';
import * as origins    from 'aws-cdk-lib/aws-cloudfront-origins';
import * as acm        from 'aws-cdk-lib/aws-certificatemanager';
import * as route53    from 'aws-cdk-lib/aws-route53';
import * as r53targets from 'aws-cdk-lib/aws-route53-targets';
import * as lambda     from 'aws-cdk-lib/aws-lambda';
import * as lambdaNode from 'aws-cdk-lib/aws-lambda-nodejs';
import * as iam        from 'aws-cdk-lib/aws-iam';
import * as cognito    from 'aws-cdk-lib/aws-cognito';
import { Construct }   from 'constructs';

interface HostingStackProps extends cdk.StackProps {
  domainName:           string;
  userPool:             cognito.UserPool;
  userPoolClient:       cognito.UserPoolClient;
  cognitoHostedUiBase:  string;
}

export class HostingStack extends cdk.Stack {
  constructor(scope: Construct, id: string, props: HostingStackProps) {
    super(scope, id, props);

    // ── S3 Bucket ─────────────────────────────────────────────────────────────
    //
    // The bucket holds the build output (HTML, CSS, JS, images).
    //
    // blockPublicAccess: BLOCK_ALL
    //   No one can reach files via an S3 URL. CloudFront is the only reader.
    //   This is enforced by both the bucket setting AND a bucket policy we add
    //   after creating the CloudFront distribution (see further down).
    //
    // versioned: true
    //   S3 keeps every version of every file. If a bad deploy goes out, you can
    //   roll back by pointing CloudFront at the previous version. Also satisfies
    //   audit requirements in regulated environments.
    //
    // removalPolicy: RETAIN
    //   If you delete this CDK stack, the bucket is NOT deleted. Prevents
    //   accidental data loss. You must empty and delete the bucket manually.
    const siteBucket = new s3.Bucket(this, 'SiteBucket', {
      bucketName:         `bifrost-site-${this.account}`,
      blockPublicAccess:  s3.BlockPublicAccess.BLOCK_ALL,
      versioned:          true,
      removalPolicy:      cdk.RemovalPolicy.RETAIN,
      encryption:         s3.BucketEncryption.S3_MANAGED,
    });

    // ── Route 53 Hosted Zone ──────────────────────────────────────────────────
    //
    // fromLookup reads your existing Route 53 hosted zone. It makes an API call
    // during 'cdk synth' and caches the result in cdk.context.json. On subsequent
    // synths the cached value is used (important in CI where you may not have
    // Route 53 read permission at synth time).
    //
    // Commit cdk.context.json to avoid the live lookup in CI.
    const hostedZone = route53.HostedZone.fromLookup(this, 'HostedZone', {
      domainName: props.domainName,
    });

    // ── ACM TLS Certificate ───────────────────────────────────────────────────
    //
    // AWS Certificate Manager issues and auto-renews free TLS certificates.
    //
    // IMPORTANT: CloudFront only accepts certificates in us-east-1.
    // We're already deploying this stack to us-east-1 (see bin/bifrost.ts), so
    // this just works.
    //
    // CertificateValidation.fromDns automatically creates the required CNAME
    // record in Route 53 to prove we own the domain. The certificate moves from
    // PENDING_VALIDATION → ISSUED within 2-5 minutes.
    const certificate = new acm.Certificate(this, 'Certificate', {
      domainName: props.domainName,
      validation: acm.CertificateValidation.fromDns(hostedZone),
    });

    // ── Lambda@Edge Auth Handler ──────────────────────────────────────────────
    //
    // Lambda@Edge is a variant of AWS Lambda that runs ON CloudFront's edge
    // nodes worldwide, not in a fixed AWS region. This means the auth check
    // runs as close as possible to the user — typically <10ms of added latency.
    //
    // "Viewer Request" trigger: runs BEFORE CloudFront checks its cache or
    // contacts S3. Every single HTTP request hits this function.
    //
    // Constraints to be aware of:
    //   - Max 5 second execution timeout (viewer request)
    //   - Max 128 MB memory
    //   - Must be x86_64 (no ARM64 support)
    //   - Must be in us-east-1 (same as this stack) ✓
    //   - Environment variables ARE supported (added Nov 2023)
    //
    // NodejsFunction uses esbuild to bundle the TypeScript source into a single
    // minified .js file. No docker required; esbuild runs locally.
    // format: 'cjs' converts the ESM source (including the 'jose' package)
    // to CommonJS, which Node.js 20 Lambda still expects by default.
    const authFn = new lambdaNode.NodejsFunction(this, 'AuthHandler', {
      entry:        path.join(__dirname, 'edge-auth/src/index.ts'),
      handler:      'handler',
      runtime:      lambda.Runtime.NODEJS_20_X,
      architecture: lambda.Architecture.X86_64,
      memorySize:   128,
      timeout:      cdk.Duration.seconds(5),
      bundling: {
        minify:          true,
        target:          'node20',
        format:          lambdaNode.OutputFormat.CJS,
        // Bundle everything. The Lambda runtime does NOT have our node_modules —
        // esbuild packs them into the single output file.
        externalModules: [],
      },
      // These are read by the auth handler at runtime.
      // The COGNITO_DOMAIN and CLIENT_ID are known at deploy time because
      // they're CloudFormation token references (resolved by CFn at deploy).
      environment: {
        COGNITO_DOMAIN: props.cognitoHostedUiBase,
        CLIENT_ID:      props.userPoolClient.userPoolClientId,
        USER_POOL_ID:   props.userPool.userPoolId,
        REDIRECT_URI:   `https://${props.domainName}/auth/callback`,
        REGION:         'us-east-1',
      },
    });

    // ── CloudFront Distribution ───────────────────────────────────────────────
    //
    // CloudFront is a Content Delivery Network (CDN). It caches your static
    // files at ~450 edge locations worldwide so users get fast responses from
    // a nearby node instead of always hitting your S3 bucket in Virginia.
    //
    // S3BucketOrigin.withOriginAccessControl() does two things automatically:
    //   1. Creates an Origin Access Control (OAC) — a mechanism that lets
    //      CloudFront sign requests to S3, so S3 can verify they came from
    //      YOUR distribution and not a random caller.
    //   2. Adds a bucket policy granting only this distribution read access.
    //
    // ViewerProtocolPolicy.REDIRECT_TO_HTTPS: HTTP requests get a 301 to HTTPS.
    //
    // priceClass PRICE_CLASS_100: serve only from US/Europe/Israel edge nodes.
    //   Cheapest option. Use PRICE_CLASS_ALL to serve from every location globally.
    //
    // errorResponses: When S3 returns 403 (object not found with OAC, which
    //   looks like a 403 not a 404), serve /index.html with 200. This is
    //   standard for single-page apps and Astro's file-based routing.
    const distribution = new cf.Distribution(this, 'Distribution', {
      defaultBehavior: {
        origin:                origins.S3BucketOrigin.withOriginAccessControl(siteBucket),
        viewerProtocolPolicy:  cf.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
        cachePolicy:           cf.CachePolicy.CACHING_OPTIMIZED,
        edgeLambdas: [
          {
            // currentVersion creates a new Lambda version on every deploy when
            // the function code or configuration changes. Lambda@Edge requires
            // a specific version — you can't use $LATEST.
            functionVersion: authFn.currentVersion,
            eventType:       cf.LambdaEdgeEventType.VIEWER_REQUEST,
            includeBody:     false,
          },
        ],
      },
      domainNames:       [props.domainName],
      certificate,
      defaultRootObject: 'index.html',
      errorResponses: [
        {
          httpStatus:         403,
          responseHttpStatus: 200,
          responsePagePath:   '/index.html',
        },
        {
          httpStatus:         404,
          responseHttpStatus: 404,
          responsePagePath:   '/404.html',
        },
      ],
      priceClass: cf.PriceClass.PRICE_CLASS_100,
    });

    // ── Route 53 DNS Records ──────────────────────────────────────────────────
    //
    // An "alias" record is a Route 53 extension of the DNS standard. Unlike a
    // CNAME, it can point to AWS resources at the zone apex (naked domain).
    // It resolves to the same IP addresses as CloudFront and is free of charge.
    //
    // Both A (IPv4) and AAAA (IPv6) records are created so the site is reachable
    // on either protocol.
    new route53.ARecord(this, 'AliasRecord', {
      zone:       hostedZone,
      recordName: props.domainName,
      target:     route53.RecordTarget.fromAlias(
        new r53targets.CloudFrontTarget(distribution)
      ),
    });

    new route53.AaaaRecord(this, 'AaaaAliasRecord', {
      zone:       hostedZone,
      recordName: props.domainName,
      target:     route53.RecordTarget.fromAlias(
        new r53targets.CloudFrontTarget(distribution)
      ),
    });

    // ── GitHub Actions Deploy Role (OIDC) ─────────────────────────────────────
    //
    // Instead of creating an IAM user and storing its access key in GitHub
    // Secrets (which can leak), we use OpenID Connect (OIDC). The flow is:
    //
    //   1. GitHub Actions requests a short-lived OIDC token from GitHub.
    //   2. GitHub Actions sends the token to AWS STS AssumeRoleWithWebIdentity.
    //   3. AWS verifies the token with GitHub's OIDC endpoint.
    //   4. AWS returns temporary credentials (15-60 min).
    //   5. The workflow uses these credentials for S3/CloudFront operations.
    //
    // No long-lived key ever exists or is stored. If the credentials leak,
    // they expire in under an hour.
    //
    // OpenIdConnectProvider registers GitHub's OIDC server with your AWS account.
    // Note: AWS allows only ONE provider per URL per account. If you already have
    // one for github actions in this account, import it instead of creating it:
    //   iam.OpenIdConnectProvider.fromOpenIdConnectProviderArn(...)
    const githubProvider = new iam.OpenIdConnectProvider(this, 'GithubOidcProvider', {
      url:       'https://token.actions.githubusercontent.com',
      clientIds: ['sts.amazonaws.com'],
    });

    // The trust policy restricts which GitHub repo/branch can assume this role.
    // 'repo:jq-devlab/bifrost:ref:refs/heads/main' means ONLY pushes to the
    // main branch of this specific repo get credentials. PRs from forks cannot.
    const deployRole = new iam.Role(this, 'DeployRole', {
      roleName:  'bifrost-github-deploy',
      assumedBy: new iam.WebIdentityPrincipal(
        githubProvider.openIdConnectProviderArn,
        {
          StringLike: {
            'token.actions.githubusercontent.com:sub':
              'repo:jq-devlab/bifrost:ref:refs/heads/main',
          },
          StringEquals: {
            'token.actions.githubusercontent.com:aud': 'sts.amazonaws.com',
          },
        }
      ),
      description: 'Assumed by GitHub Actions main branch to deploy Bifrost',
    });

    // Minimal permissions: only what the deploy workflow needs.
    siteBucket.grantReadWrite(deployRole);
    distribution.grantCreateInvalidation(deployRole);

    // ── CloudFormation Outputs ─────────────────────────────────────────────────
    // Copy these into GitHub repository variables after the first 'cdk deploy'.
    new cdk.CfnOutput(this, 'SiteUrl',           { value: `https://${props.domainName}` });
    new cdk.CfnOutput(this, 'BucketName',        { value: siteBucket.bucketName });
    new cdk.CfnOutput(this, 'DistributionId',    { value: distribution.distributionId });
    new cdk.CfnOutput(this, 'DeployRoleArn',     { value: deployRole.roleArn });
  }
}
