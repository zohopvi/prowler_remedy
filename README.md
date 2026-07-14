# Prowler Remediation Workbench

A light-theme React application for importing Prowler OCSF JSON reports, visualizing security findings, reviewing source-backed guidance, binding remediations to customer attributes, generating controlled Terraform, and maintaining a local activity trail.

## Run locally

```bash
npm install
npm run dev -- --host 127.0.0.1
```

Open the URL printed by Vite, then import a `.ocsf.json` Prowler report.

## Production build

```bash
npm run build
npm run preview -- --host 127.0.0.1
```

## Included workflows

- OCSF JSON validation and local report import
- Severity, status, service and priority dashboards
- Searchable and filterable resource-level findings table
- Finding detail tabs for evidence, AWS references, Prowler source, remediation, compliance and history
- Version-matched Prowler source links
- Multi-customer Attribute Registry
- Account/role mismatch validation
- Approved Terraform template for `accessanalyzer_enabled`
- Customer-specific `.tfvars.json` and remediation manifest generation
- Downloadable generated files
- Browser-local activity history
- Responsive light-theme interface

## Security model

- Uploaded report data is processed in the browser.
- AWS access keys, secret keys and session tokens are never requested or stored.
- Terraform embeds an account precondition using `aws_caller_identity`.
- Customer configuration is kept separate from the immutable remediation template.
- Live remediation execution must use short-lived OIDC/STS credentials in a protected CI/CD workflow.

## Backend integrations for production

The UI exposes clear integration boundaries for:

- AWS Documentation MCP explanations
- Prowler Hub/API content snapshots
- GitHub App pull-request creation
- Durable PostgreSQL history
- S3/MinIO report and evidence retention
- CI/CD plan, approval, apply and Prowler rescan callbacks

These require authenticated server-side connectors and are intentionally not simulated as live services in the browser-only MVP.
# prowler_remedy
# prowler_remedy
# prowler_remedy
