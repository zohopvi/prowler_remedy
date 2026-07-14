import type { CustomerProfile, OcsfFinding } from './types';

export const severityOrder: Record<string, number> = {
  Critical: 0,
  High: 1,
  Medium: 2,
  Low: 3,
  Informational: 4,
};

export function parseReport(text: string): OcsfFinding[] {
  const parsed: unknown = JSON.parse(text);
  if (!Array.isArray(parsed)) throw new Error('The report must be a JSON array of OCSF findings.');
  if (!parsed.length) throw new Error('The report contains no findings.');
  const findings = parsed as OcsfFinding[];
  const valid = findings.every((f) => f && typeof f === 'object' && f.metadata?.event_code);
  if (!valid) throw new Error('One or more records do not contain metadata.event_code.');
  return findings;
}

export function findingKey(f: OcsfFinding) {
  return [
    f.cloud?.account?.uid,
    f.cloud?.region,
    f.metadata?.event_code,
    f.resources?.[0]?.uid,
  ].filter(Boolean).join('::');
}

export function serviceName(f: OcsfFinding) {
  return f.resources?.[0]?.group?.name || f.metadata?.event_code?.split('_')[0] || 'Other';
}

export function stats(findings: OcsfFinding[]) {
  const count = (field: 'severity' | 'status_code', value: string) =>
    findings.filter((f) => f[field]?.toUpperCase() === value.toUpperCase()).length;
  return {
    total: findings.length,
    checks: new Set(findings.map((f) => f.metadata?.event_code)).size,
    failed: count('status_code', 'FAIL'),
    passed: count('status_code', 'PASS'),
    manual: count('status_code', 'MANUAL'),
    critical: count('severity', 'Critical'),
    high: count('severity', 'High'),
  };
}

export function aggregate(findings: OcsfFinding[], accessor: (f: OcsfFinding) => string) {
  const values = new Map<string, number>();
  findings.forEach((f) => {
    const key = accessor(f) || 'Unknown';
    values.set(key, (values.get(key) || 0) + 1);
  });
  return [...values].map(([name, value]) => ({ name, value })).sort((a, b) => b.value - a.value);
}

export function download(name: string, content: string, type = 'text/plain') {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

export function generateTerraform(f: OcsfFinding, customer: CustomerProfile) {
  const checkId = f.metadata?.event_code || '';
  if (checkId !== 'accessanalyzer_enabled') {
    return {
      supported: false,
      files: {},
      message: `No approved Terraform template is registered for ${checkId}.`,
    };
  }
  const region = f.cloud?.region || customer.regions[0];
  const safeName = `${customer.name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-access-analyzer`.slice(0, 64);
  const main = `terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

variable "aws_region" { type = string }
variable "expected_account_id" { type = string }
variable "analyzer_name" { type = string }
variable "resource_tags" { type = map(string) }

provider "aws" {
  region = var.aws_region
}

data "aws_caller_identity" "current" {}

resource "terraform_data" "verify_customer_account" {
  lifecycle {
    precondition {
      condition     = data.aws_caller_identity.current.account_id == var.expected_account_id
      error_message = "Connected AWS account does not match this remediation package."
    }
  }
}

resource "aws_accessanalyzer_analyzer" "this" {
  analyzer_name = var.analyzer_name
  type          = "ACCOUNT"
  tags          = var.resource_tags

  depends_on = [terraform_data.verify_customer_account]
}
`;
  const tfvars = JSON.stringify({
    aws_region: region,
    expected_account_id: customer.accountId,
    analyzer_name: safeName,
    resource_tags: { ...customer.tags, ManagedBy: 'Terraform', Tenant: customer.id },
  }, null, 2);
  const manifest = JSON.stringify({
    schema_version: '1.0',
    tenant_id: customer.id,
    customer_name: customer.name,
    account_id: customer.accountId,
    role_arn_reference: customer.roleArn,
    region,
    check_id: checkId,
    finding_uid: f.finding_info?.uid,
    template_id: 'aws-access-analyzer-account-v1',
    expected_aws_state: 'ACTIVE',
    expected_prowler_status: 'PASS',
    generated_at: new Date().toISOString(),
  }, null, 2);
  return {
    supported: true,
    message: 'Approved remediation package generated.',
    files: { 'main.tf': main, 'customer.auto.tfvars.json': tfvars, 'remediation-manifest.json': manifest },
  };
}
