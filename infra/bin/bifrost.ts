#!/usr/bin/env node
// bin/bifrost.ts — CDK application entry point
//
// This file is the "main" of the CDK app. Running `cdk synth` or `cdk deploy`
// starts here. It instantiates the Stack classes and wires them together.
//
// CDK "Stack" = one CloudFormation stack = one deployment unit.
// We split into two stacks so auth (Cognito) and hosting (CloudFront etc.)
// can be updated independently and have clear, separate responsibilities.

import * as cdk from 'aws-cdk-lib';
import { AuthStack }    from '../lib/auth-stack';
import { HostingStack } from '../lib/hosting-stack';

const app = new cdk.App();

const domainName = 'webbastelbruchbude.de';

// Everything must be in us-east-1 because:
//   - ACM certificates for CloudFront must be in us-east-1 (AWS hard requirement)
//   - Lambda@Edge functions must be in us-east-1 (they replicate globally from there)
// Deploying both stacks to us-east-1 keeps the setup simple and consistent.
const env: cdk.Environment = {
  account: process.env.CDK_DEFAULT_ACCOUNT,
  region:  'us-east-1',
};

// Stack 1: Cognito User Pool (user accounts + login page)
const auth = new AuthStack(app, 'BifrostAuth', { env, domainName });

// Stack 2: S3 + CloudFront + Route 53 + Lambda@Edge
// It receives outputs from AuthStack to configure the Lambda@Edge auth handler.
new HostingStack(app, 'BifrostHosting', {
  env,
  domainName,
  userPool:             auth.userPool,
  userPoolClient:       auth.userPoolClient,
  cognitoHostedUiBase:  auth.cognitoHostedUiBase,
});
