// lib/auth-stack.ts
//
// This stack creates and configures Amazon Cognito — the AWS service that
// manages user accounts and authentication for Bifrost.
//
// Cognito has three main concepts:
//   User Pool     — the "database" of users. Stores usernames, hashed passwords,
//                   email addresses, MFA settings, etc.
//   App Client    — represents THIS application to Cognito. Controls which OAuth
//                   flows are allowed, which redirect URLs are trusted, and
//                   which scopes can be requested.
//   User Pool Domain — a subdomain on amazoncognito.com that hosts the
//                   pre-built login/logout UI, so you don't have to build one.

import * as cdk     from 'aws-cdk-lib';
import * as cognito from 'aws-cdk-lib/aws-cognito';
import { Construct } from 'constructs';

interface AuthStackProps extends cdk.StackProps {
  domainName: string;
}

export class AuthStack extends cdk.Stack {
  // These are exported so HostingStack can pass them to Lambda@Edge.
  readonly userPool:            cognito.UserPool;
  readonly userPoolClient:      cognito.UserPoolClient;
  readonly cognitoHostedUiBase: string;  // e.g. https://bifrost-123.auth.us-east-1.amazoncognito.com

  constructor(scope: Construct, id: string, props: AuthStackProps) {
    super(scope, id, props);

    // ── User Pool ────────────────────────────────────────────────────────────
    //
    // The User Pool holds every user account. Key decisions made here:
    //
    // selfSignUpEnabled: false
    //   Users can NOT create their own accounts. An admin (you) must create
    //   them via the AWS console, CLI, or a future admin API. This is correct
    //   for a private hub.
    //
    // signInAliases: { email: true }
    //   Users log in with their email address rather than a username. Simpler
    //   to remember.
    //
    // autoVerify: { email: true }
    //   When an admin creates a user, Cognito sends a verification email.
    //   The user clicks the link and their email is marked verified.
    //
    // removalPolicy: RETAIN
    //   CRITICAL: if you accidentally destroy this stack, Cognito does NOT
    //   delete the User Pool. This prevents accidental data loss. Change to
    //   DESTROY only in a throwaway dev environment.
    this.userPool = new cognito.UserPool(this, 'UserPool', {
      userPoolName:      'bifrost-users',
      selfSignUpEnabled: false,
      signInAliases:     { email: true },
      autoVerify:        { email: true },
      passwordPolicy: {
        minLength:         12,
        requireLowercase:  true,
        requireUppercase:  true,
        requireDigits:     true,
        requireSymbols:    false,
      },
      accountRecovery: cognito.AccountRecovery.EMAIL_ONLY,
      removalPolicy:   cdk.RemovalPolicy.RETAIN,
    });

    // ── Hosted UI Domain ─────────────────────────────────────────────────────
    //
    // This creates a URL like:
    //   https://bifrost-<accountId>.auth.us-east-1.amazoncognito.com
    //
    // The prefix must be globally unique across all AWS accounts in the region.
    // Using the account ID as a suffix makes it unique without guessing.
    //
    // The Hosted UI is a complete, AWS-managed login/logout/forgot-password
    // page. You do NOT need to build or host a login form yourself.
    // Later, when we add Google Sign-In, a "Sign in with Google" button will
    // automatically appear on this page — no code changes needed on our end.
    const domainPrefix = `bifrost-${cdk.Stack.of(this).account}`;
    const userPoolDomain = this.userPool.addDomain('HostedUiDomain', {
      cognitoDomain: { domainPrefix },
    });

    // baseUrl() returns the full https:// URL without a trailing slash.
    this.cognitoHostedUiBase = userPoolDomain.baseUrl();

    // ── App Client ───────────────────────────────────────────────────────────
    //
    // Each application that integrates with this User Pool gets its own client.
    // The client defines:
    //
    // generateSecret: false
    //   A "public client" — no client secret. This is the right choice for
    //   Lambda@Edge because we use PKCE (see auth handler) instead of a secret.
    //   PKCE achieves the same security goal without embedding a secret anywhere.
    //
    // oAuth.flows.authorizationCodeGrant: true
    //   The Authorization Code flow: user logs in → Cognito issues a short-lived
    //   code → our Lambda exchanges the code for tokens. The token never travels
    //   through the browser URL bar.
    //
    // callbackUrls
    //   Cognito will ONLY redirect back to URLs on this list after login.
    //   This prevents an attacker from tricking Cognito into sending tokens to
    //   their own site via a forged redirect_uri.
    this.userPoolClient = this.userPool.addClient('BifrostWebClient', {
      userPoolClientName: 'bifrost-web',
      generateSecret:     false,
      authFlows: {
        userPassword: true,
        userSrp:      true,
      },
      oAuth: {
        flows:  { authorizationCodeGrant: true },
        scopes: [
          cognito.OAuthScope.OPENID,
          cognito.OAuthScope.EMAIL,
          cognito.OAuthScope.PROFILE,
        ],
        callbackUrls: [`https://${props.domainName}/auth/callback`],
        logoutUrls:   [`https://${props.domainName}/`],
      },
      // Token lifetimes. The id_token is stored in the browser cookie;
      // it's valid for 1 hour before the user must log in again.
      // Adjust accessTokenValidity for API use cases.
      idTokenValidity:      cdk.Duration.hours(1),
      accessTokenValidity:  cdk.Duration.hours(1),
      refreshTokenValidity: cdk.Duration.days(30),
    });

    // ── CloudFormation Outputs ───────────────────────────────────────────────
    // These appear in the AWS console and in 'cdk deploy' output. Useful for
    // manual troubleshooting or bootstrapping the first admin user.
    new cdk.CfnOutput(this, 'UserPoolId',    { value: this.userPool.userPoolId });
    new cdk.CfnOutput(this, 'ClientId',      { value: this.userPoolClient.userPoolClientId });
    new cdk.CfnOutput(this, 'CognitoDomain', { value: this.cognitoHostedUiBase });
    new cdk.CfnOutput(this, 'CreateUserCmd', {
      value: [
        'aws cognito-idp admin-create-user',
        `--user-pool-id ${this.userPool.userPoolId}`,
        '--username user@example.com',
        '--temporary-password "Change1t!"',
        '--region us-east-1',
      ].join(' '),
      description: 'Run this to create your first user (replace email & password)',
    });
  }
}
