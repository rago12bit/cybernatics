# Sekurova API reference

_Generated from the OpenAPI 3.1.0 spec by `scripts/gen-api-docs.py`; do not edit._

All endpoints except `/healthz` need `Authorization: Bearer <SEKUROVA_API_TOKEN>`.
The WebSocket `/scans/{id}/ws` authenticates with a first message `{"token": "..."}` (or `{}` from a
signed-in browser, see below) and then streams `snapshot`, `tool.finished` and `scan.finished` events.

## `POST /scans`

Create Scan


## `GET /scans`

List Scans

- `limit` (query)

## `POST /scans/upload`

Upload Scan


## `GET /assets`

List Assets

- `limit` (query)

## `GET /assets/{asset_id}/overview`

Get Asset Overview

- `asset_id` (path, required)
- `fix_first_limit` (query)

## `POST /assets/web`

Register Web Asset


## `PUT /assets/{asset_id}/source`

Set Web Asset Source

- `asset_id` (path, required)

## `GET /assets/{asset_id}/verification`

Get Asset Verification

- `asset_id` (path, required)

## `POST /assets/{asset_id}/verify`

Verify Asset Endpoint

- `asset_id` (path, required)

## `POST /assets/{asset_id}/campaigns`

Start Dast Campaign

- `asset_id` (path, required)

## `GET /assets/{asset_id}/campaigns`

List Dast Campaigns

- `asset_id` (path, required)
- `limit` (query)

## `GET /assets/{asset_id}/issues`

List Issues

- `asset_id` (path, required)
- `severity` (query)
- `category` (query)
- `triage` (query)
- `sla` (query)
- `priority` (query)
- `tag` (query)
- `sort` (query)
- `limit` (query)
- `offset` (query)

## `GET /assets/{asset_id}/dependencies`

Get Dependencies

- `asset_id` (path, required)

## `GET /assets/{asset_id}/issues/{issue_id}`

Get One Issue

- `asset_id` (path, required)
- `issue_id` (path, required)

## `POST /assets/{asset_id}/issues/{issue_id}/triage`

Triage One Issue

- `asset_id` (path, required)
- `issue_id` (path, required)

## `POST /assets/{asset_id}/issues/bulk-triage`

Bulk Triage Issues

- `asset_id` (path, required)

## `GET /assets/{asset_id}/issues/{issue_id}/history`

Get Issue History

- `asset_id` (path, required)
- `issue_id` (path, required)

## `GET /scans/{scan_id}/guidance`

Get Guidance

- `scan_id` (path, required)
- `finding_id` (query, required)

## `POST /scans/{scan_id}/suggestion`

Create Suggestion

- `scan_id` (path, required)

## `POST /assets/{asset_id}/issues/{issue_id}/verified-fix`

Start Verified Fix

- `asset_id` (path, required)
- `issue_id` (path, required)

## `GET /assets/{asset_id}/issues/{issue_id}/verified-fix`

Get Verified Fix

- `asset_id` (path, required)
- `issue_id` (path, required)

## `POST /assets/{asset_id}/issues/{issue_id}/verified-fix/approve`

Approve Verified Fix

- `asset_id` (path, required)
- `issue_id` (path, required)

## `POST /assets/{asset_id}/issues/{issue_id}/verified-fix/reject`

Reject Verified Fix

- `asset_id` (path, required)
- `issue_id` (path, required)

## `POST /assets/{asset_id}/issues/{issue_id}/triage-assistant`

Create Triage Assessment

- `asset_id` (path, required)
- `issue_id` (path, required)

## `GET /assets/{asset_id}/issues/{issue_id}/triage-assistant`

Get Triage Assessment

- `asset_id` (path, required)
- `issue_id` (path, required)

## `POST /assets/{asset_id}/hypotheses/generate`

Generate Hypotheses

- `asset_id` (path, required)

## `GET /assets/{asset_id}/hypotheses`

List Hypotheses Endpoint

- `asset_id` (path, required)
- `status` (query)

## `POST /assets/{asset_id}/hypotheses/{hypothesis_id}/promote`

Promote Hypothesis Endpoint

- `asset_id` (path, required)
- `hypothesis_id` (path, required)

## `POST /assets/{asset_id}/hypotheses/{hypothesis_id}/dismiss`

Dismiss Hypothesis Endpoint

- `asset_id` (path, required)
- `hypothesis_id` (path, required)

## `GET /assets/{asset_id}/threat-model`

Get Threat Model Endpoint

- `asset_id` (path, required)

## `PUT /assets/{asset_id}/threat-model`

Save Threat Model Endpoint

- `asset_id` (path, required)

## `POST /assets/{asset_id}/threat-model/regenerate`

Regenerate Threat Model Endpoint

- `asset_id` (path, required)

## `GET /settings/retention`

Get Retention Settings Endpoint


## `PUT /settings/retention`

Save Retention Settings Endpoint


## `GET /plugins`

List Plugins Endpoint


## `PUT /plugins/{plugin_name}/allowlist`

Set Plugin Allowed Endpoint

- `plugin_name` (path, required)

## `GET /settings/integrations`

Get Integration Settings Endpoint


## `PUT /settings/integrations`

Save Integration Settings Endpoint


## `GET /assets/{asset_id}/attack-paths`

List Attack Paths Endpoint

- `asset_id` (path, required)

## `POST /assets/{asset_id}/copilot/conversations`

Start Conversation

- `asset_id` (path, required)

## `POST /assets/{asset_id}/copilot/conversations/{conversation_id}/messages`

Post Copilot Message

- `asset_id` (path, required)
- `conversation_id` (path, required)

## `GET /assets/{asset_id}/copilot/conversations/{conversation_id}/messages`

List Copilot Messages

- `asset_id` (path, required)
- `conversation_id` (path, required)

## `GET /risk/feeds`

Risk Feeds


## `GET /scans/{scan_id}`

Get Scan

- `scan_id` (path, required)

## `GET /scans/{scan_id}/findings`

Get Findings

- `scan_id` (path, required)
- `severity` (query)
- `category` (query)
- `tool` (query)
- `path` (query)
- `sort` (query)
- `limit` (query)
- `offset` (query)

## `GET /scans/{scan_id}/compare`

Compare Scans

- `scan_id` (path, required)
- `against` (query, required)

## `GET /scans/{scan_id}/cost`

Get Scan Cost

- `scan_id` (path, required)

## `GET /costs/summary`

Get Cost Summary

- `days` (query)

## `GET /scans/{scan_id}/export`

Export Scan

- `scan_id` (path, required)
- `format` (query)

## `POST /v2/ingest`

Ingest


## `GET /v2/imports/{import_id}`

Get Import

- `import_id` (path, required)

## `POST /v2/imports/{import_id}/confirm`

Confirm Import

- `import_id` (path, required)

## `POST /v2/imports/{import_id}/cancel`

Cancel Import

- `import_id` (path, required)

## `POST /v2/imports/{import_id}/revert`

Revert Import

- `import_id` (path, required)

## `GET /v2/tests/{test_id}/imports`

List Test Imports

- `test_id` (path, required)

## `GET /v2/projects/{project_id}/tests`

List Project Tests

- `project_id` (path, required)

## `GET /v2/parsers`

List Parsers


## `GET /v2/projects/{project_id}/dedup`

Dedup Overview

- `project_id` (path, required)

## `GET /v2/projects/{project_id}/dedup/history`

Dedup History

- `project_id` (path, required)
- `source` (query)

## `POST /v2/projects/{project_id}/dedup/preview`

Dedup Preview

- `project_id` (path, required)

## `POST /v2/projects/{project_id}/dedup/apply`

Dedup Apply

- `project_id` (path, required)

## `POST /v2/mappings/analyze`

Analyze Sample


## `POST /v2/mappings/preview`

Preview Mapping


## `GET /v2/mappings`

List All


## `POST /v2/mappings`

Save Mapping


## `GET /v2/mappings/{mapping_id}`

Get One

- `mapping_id` (path, required)

## `POST /v2/cvss/v4`

Score Cvss


## `GET /v2/cwe`

Search Cwe

- `q` (query)
- `limit` (query)

## `GET /v2/projects/{project_id}/routes`

List Routes

- `project_id` (path, required)

## `POST /v2/projects/{project_id}/manual-findings`

Record Manual

- `project_id` (path, required)

## `GET /v2/projects/{project_id}/manual-findings`

List Manual

- `project_id` (path, required)
- `issue_id` (query)

## `GET /v2/manual-findings/{manual_id}`

Get Manual

- `manual_id` (path, required)

## `POST /v2/manual-findings/{manual_id}/attachments`

Add Attachment

- `manual_id` (path, required)

## `POST /v2/attachments/{attachment_id}/link`

Attachment Link

- `attachment_id` (path, required)

## `GET /v2/attachments/{attachment_id}/download`

Download Attachment

- `attachment_id` (path, required)
- `token` (query, required)

## `GET /v2/connector-kinds`

Kinds


## `GET /v2/connectors`

List Connectors

- `project_id` (query)

## `POST /v2/connectors`

Create Connector


## `GET /v2/connectors/{connector_id}`

Get Connector

- `connector_id` (path, required)

## `PATCH /v2/connectors/{connector_id}`

Update Connector

- `connector_id` (path, required)

## `DELETE /v2/connectors/{connector_id}`

Delete Connector

- `connector_id` (path, required)

## `POST /v2/connectors/{connector_id}/run`

Run Connector

- `connector_id` (path, required)

## `GET /v2/projects/{project_id}/sla`

Get Sla

- `project_id` (path, required)

## `PUT /v2/projects/{project_id}/sla`

Put Sla

- `project_id` (path, required)

## `GET /v2/projects/{project_id}/priority`

Get Priority

- `project_id` (path, required)

## `PUT /v2/projects/{project_id}/priority`

Put Priority

- `project_id` (path, required)

## `POST /v2/projects/{project_id}/priority/preview`

Preview Priority

- `project_id` (path, required)

## `GET /v2/checklists`

List Checklists


## `GET /v2/projects/{project_id}/engagements`

List Engagements

- `project_id` (path, required)

## `POST /v2/projects/{project_id}/engagements`

Create Engagement

- `project_id` (path, required)

## `GET /v2/engagements/{engagement_id}`

Get Engagement

- `engagement_id` (path, required)

## `PATCH /v2/engagements/{engagement_id}`

Patch Engagement

- `engagement_id` (path, required)

## `GET /v2/engagements/{engagement_id}/checklist`

Get Checklist

- `engagement_id` (path, required)

## `PUT /v2/engagements/{engagement_id}/checklist/{item_id}`

Put Checklist Item

- `engagement_id` (path, required)
- `item_id` (path, required)

## `POST /v2/engagements/{engagement_id}/close`

Close Engagement

- `engagement_id` (path, required)

## `GET /v2/engagements/{engagement_id}/report`

Get Report

- `engagement_id` (path, required)
- `format` (query)

## `GET /v2/issues/{issue_id}/retest`

Get Retest

- `issue_id` (path, required)

## `POST /v2/issues/{issue_id}/retest`

Step

- `issue_id` (path, required)

## `POST /v2/issues/{issue_id}/retest/run`

Run Targeted

- `issue_id` (path, required)

## `GET /v2/people`

List People


## `GET /v2/issues/{issue_id}/notes`

List Notes

- `issue_id` (path, required)

## `POST /v2/issues/{issue_id}/notes`

Add Note

- `issue_id` (path, required)

## `PATCH /v2/notes/{note_id}`

Edit Note

- `note_id` (path, required)

## `DELETE /v2/notes/{note_id}`

Delete Note

- `note_id` (path, required)

## `POST /v2/notes/{note_id}/attachments`

Add Note File

- `note_id` (path, required)

## `POST /v2/note-attachments/{attachment_id}/link`

Note File Link

- `attachment_id` (path, required)

## `GET /v2/mentions`

My Mentions


## `GET /v2/issues/{issue_id}/tags`

Issue Tags

- `issue_id` (path, required)

## `PUT /v2/issues/{issue_id}/tags`

Set Issue Tags

- `issue_id` (path, required)

## `GET /v2/projects/{project_id}/tags`

Project Tags

- `project_id` (path, required)

## `PUT /v2/projects/{project_id}/tags`

Set Project Tags

- `project_id` (path, required)

## `PUT /v2/projects/{project_id}/portfolio`

Assign Portfolio

- `project_id` (path, required)

## `GET /v2/portfolios`

List Portfolios


## `POST /v2/portfolios`

Create Portfolio


## `PUT /v2/portfolios/{portfolio_id}/tags`

Set Portfolio Tags

- `portfolio_id` (path, required)

## `GET /v2/risk-acceptance-policy`

Policy


## `POST /v2/projects/{project_id}/risk-acceptances`

Request Acceptance

- `project_id` (path, required)

## `GET /v2/projects/{project_id}/risk-acceptances`

Project Acceptances

- `project_id` (path, required)
- `issue_id` (query)

## `GET /v2/risk-acceptances`

All Acceptances

- `state` (query)

## `GET /v2/risk-acceptances/{acceptance_id}`

One

- `acceptance_id` (path, required)

## `POST /v2/risk-acceptances/{acceptance_id}/approve`

Risk Acceptance Approve

- `acceptance_id` (path, required)

## `POST /v2/risk-acceptances/{acceptance_id}/reject`

Risk Acceptance Reject

- `acceptance_id` (path, required)

## `POST /v2/risk-acceptances/{acceptance_id}/withdraw`

Risk Acceptance Withdraw

- `acceptance_id` (path, required)

## `POST /v2/risk-acceptances/{acceptance_id}/expire`

Risk Acceptance Expire

- `acceptance_id` (path, required)

## `POST /v2/risk-acceptances/{acceptance_id}/reinstate`

Risk Acceptance Reinstate

- `acceptance_id` (path, required)

## `POST /v2/risk-acceptances/{acceptance_id}/extend`

Extend

- `acceptance_id` (path, required)

## `POST /v2/risk-acceptances/{acceptance_id}/attachments`

Add Proof

- `acceptance_id` (path, required)

## `GET /v2/rules/catalogue`

Rules Catalogue


## `GET /v2/rules/templates`

Rules Templates


## `GET /v2/rules`

List Rules

- `project_id` (query)

## `POST /v2/rules`

Create Rule


## `GET /v2/rules/{rule_id}`

Get Rule

- `rule_id` (path, required)

## `PUT /v2/rules/{rule_id}`

Update Rule

- `rule_id` (path, required)

## `DELETE /v2/rules/{rule_id}`

Delete Rule

- `rule_id` (path, required)

## `PUT /v2/rules/{rule_id}/enabled`

Enable Rule

- `rule_id` (path, required)

## `POST /v2/rules/test`

Test Draft


## `POST /v2/rules/{rule_id}/test`

Test Rule

- `rule_id` (path, required)

## `GET /v2/rule-runs`

List Runs

- `rule_id` (query)
- `status` (query)
- `limit` (query)

## `GET /v2/rule-runs/{run_id}`

Get Run

- `run_id` (path, required)

## `POST /v2/rule-runs/{run_id}/confirm`

Confirm Run

- `run_id` (path, required)

## `POST /v2/rule-runs/{run_id}/dismiss`

Dismiss Run

- `run_id` (path, required)

## `GET /v2/issues/{issue_id}/assignee`

Get Owner

- `issue_id` (path, required)

## `PUT /v2/issues/{issue_id}/assignee`

Set Owner

- `issue_id` (path, required)

## `PUT /v2/issues/{issue_id}/priority`

Set Priority

- `issue_id` (path, required)

## `GET /v2/notifications`

Inbox

- `unread` (query)

## `POST /v2/notifications/read`

Mark Read


## `GET /v2/notification-prefs`

My Prefs


## `PUT /v2/notification-prefs`

Save My Prefs


## `GET /v2/notification-prefs/team`

Team Prefs


## `PUT /v2/notification-prefs/team`

Save Team Prefs


## `GET /v2/issues/{issue_id}/watchers`

Get Watchers

- `issue_id` (path, required)

## `PUT /v2/issues/{issue_id}/watch`

Watch

- `issue_id` (path, required)

## `DELETE /v2/issues/{issue_id}/watch`

Unwatch

- `issue_id` (path, required)

## `GET /v2/projects/{project_id}/tickets`

Get Config

- `project_id` (path, required)

## `PUT /v2/projects/{project_id}/tickets`

Save Config

- `project_id` (path, required)

## `GET /v2/projects/{project_id}/groups`

List Groups

- `project_id` (path, required)

## `POST /v2/projects/{project_id}/groups`

Make Group

- `project_id` (path, required)

## `GET /v2/groups/{group_id}`

Get Group

- `group_id` (path, required)

## `PUT /v2/issues/{issue_id}/group`

Set Issue Group

- `issue_id` (path, required)

## `GET /v2/issues/{issue_id}/ticket`

Get Ticket

- `issue_id` (path, required)

## `POST /v2/issues/{issue_id}/ticket`

File Ticket

- `issue_id` (path, required)

## `POST /v2/issues/{issue_id}/ticket/sync`

Sync Ticket

- `issue_id` (path, required)

## `GET /v2/calendar`

Get Calendar

- `from` (query, required)
- `to` (query, required)
- `project_id` (query)
- `kinds` (query)

## `GET /v2/components`

Search Components

- `purl` (query, required)
- `version` (query)
- `project_id` (query)

## `GET /v2/libraries`

List Libraries

- `q` (query)
- `ecosystem` (query)
- `limit` (query)

## `GET /v2/advisories`

List Advisories

- `state` (query)
- `q` (query)
- `kev` (query)
- `limit` (query)

## `GET /v2/advisories/{vuln_key}`

Get Impact

- `vuln_key` (path, required)

## `POST /v2/advisories/{vuln_key}/issues`

Create Issues

- `vuln_key` (path, required)

## `GET /v2/advisory-feeds`

Feeds


## `PUT /v2/projects/{project_id}/owner`

Set Owner

- `project_id` (path, required)

## `GET /v2/projects/{project_id}/owner`

Get Owner

- `project_id` (path, required)

## `POST /v2/advisories/{vuln_key}/vex-drafts`

Draft Vex

- `vuln_key` (path, required)

## `POST /v2/vex/{statement_id}/confirm`

Confirm Vex

- `statement_id` (path, required)

## `POST /v2/vex/{statement_id}/reject`

Reject Vex

- `statement_id` (path, required)

## `POST /v2/vex/{statement_id}/withdraw`

Withdraw Vex

- `statement_id` (path, required)

## `GET /v2/projects/{project_id}/vex`

Project Vex

- `project_id` (path, required)

## `GET /v2/projects/{project_id}/vex/openvex`

Project Openvex

- `project_id` (path, required)

## `GET /v2/projects/{project_id}/vex/cyclonedx`

Project Cyclonedx Vex

- `project_id` (path, required)

## `GET /v2/compliance/frameworks`

List Frameworks


## `GET /v2/compliance/frameworks/{framework_id}`

Get Framework

- `framework_id` (path, required)

## `GET /v2/projects/{project_id}/asvs`

Project Asvs

- `project_id` (path, required)
- `level` (query)

## `PUT /v2/projects/{project_id}/asvs/{requirement}`

Set Asvs Status

- `project_id` (path, required)
- `requirement` (path, required)

## `POST /v2/evidence-packs/preview`

Preview Pack


## `GET /v2/evidence-packs`

List Packs


## `POST /v2/evidence-packs`

Create Pack


## `GET /v2/evidence-packs/{pack_id}/bundle`

Get Pack Bundle

- `pack_id` (path, required)

## `GET /v2/metrics`

List Metrics


## `GET /v2/metrics/issues`

Metric Issues

- `kind` (query, required)
- `band` (query)
- `in_portfolio` (query)
- `in_project` (query)
- `older_than` (query)
- `after` (query)
- `limit` (query)
- `portfolio` (query)
- `project` (query)
- `tag` (query)
- `from` (query)
- `to` (query)

## `GET /v2/metrics/{metric_id}`

Get Metric

- `metric_id` (path, required)
- `portfolio` (query)
- `project` (query)
- `tag` (query)
- `from` (query)
- `to` (query)
- `group` (query)

## `GET /v2/issues`

List Issues

- `q` (query)
- `sort` (query)
- `after` (query)
- `limit` (query)
- `count` (query)

## `GET /v2/issues/parse`

Parse Query

- `q` (query)

## `GET /v2/issues/suggest`

Suggest

- `key` (query, required)
- `prefix` (query)

## `GET /v2/issue-views`

List Views


## `POST /v2/issue-views`

Create View


## `POST /v2/issue-views/import`

Import Views


## `GET /v2/issue-views/{view_id}`

Get View

- `view_id` (path, required)

## `PUT /v2/issue-views/{view_id}`

Save View

- `view_id` (path, required)

## `DELETE /v2/issue-views/{view_id}`

Delete View

- `view_id` (path, required)

## `POST /v2/issue-views/{view_id}/copy`

Copy View

- `view_id` (path, required)

## `GET /v2/me/tables/{table}`

Get Table Prefs

- `table` (path, required)

## `PUT /v2/me/tables/{table}`

Set Table Prefs

- `table` (path, required)

## `POST /v2/issues/bulk/preview`

Preview Bulk


## `POST /v2/issues/bulk`

Apply Bulk


## `POST /v2/issue-batches/{batch_id}/undo`

Undo Bulk

- `batch_id` (path, required)

## `GET /auth/session`

Session


## `POST /auth/logout`

Logout


## `GET /v2/users`

List Users


## `POST /v2/users`

Create User


## `GET /v2/users/{user_id}`

Get User

- `user_id` (path, required)

## `PATCH /v2/users/{user_id}`

Update User

- `user_id` (path, required)

## `PUT /v2/users/{user_id}/roles`

Set Role

- `user_id` (path, required)

## `DELETE /v2/users/{user_id}/roles/{override_id}`

Remove Role

- `user_id` (path, required)
- `override_id` (path, required)

## `GET /v2/roles`

Roles


## `GET /v2/me/tokens`

My Tokens


## `POST /v2/me/tokens`

Make Token


## `DELETE /v2/me/tokens/{token_id}`

Revoke Token

- `token_id` (path, required)

## `GET /auth/sso/discover`

Discover

- `email` (query, required)

## `GET /auth/sso/{provider_id}/start`

Start

- `provider_id` (path, required)
- `next` (query)
- `login_hint` (query)

## `GET /auth/oidc/callback`

Oidc Callback

- `code` (query)
- `state` (query)
- `error` (query)

## `GET /auth/saml/{provider_id}/metadata`

Saml Metadata

- `provider_id` (path, required)

## `POST /auth/saml/{provider_id}/acs`

Saml Acs

- `provider_id` (path, required)

## `GET /v2/sso/providers`

List Providers


## `POST /v2/sso/providers`

Create Provider


## `GET /v2/sso/providers/{provider_id}`

Get Provider

- `provider_id` (path, required)

## `PATCH /v2/sso/providers/{provider_id}`

Update Provider

- `provider_id` (path, required)

## `DELETE /v2/sso/providers/{provider_id}`

Delete Provider

- `provider_id` (path, required)

## `POST /v2/sso/providers/{provider_id}/test`

Test Provider

- `provider_id` (path, required)

## `GET /scim/v2/ServiceProviderConfig`

Config


## `GET /scim/v2/ResourceTypes`

Types


## `GET /scim/v2/Users`

List Users

- `filter` (query)
- `startIndex` (query)
- `count` (query)

## `POST /scim/v2/Users`

Create User


## `GET /scim/v2/Users/{user_id}`

Get User

- `user_id` (path, required)

## `PUT /scim/v2/Users/{user_id}`

Replace User

- `user_id` (path, required)

## `PATCH /scim/v2/Users/{user_id}`

Patch User

- `user_id` (path, required)

## `DELETE /scim/v2/Users/{user_id}`

Delete User

- `user_id` (path, required)

## `GET /v2/scim/tokens`

Tokens


## `POST /v2/scim/tokens`

Make Token


## `DELETE /v2/scim/tokens/{token_id}`

Revoke Token

- `token_id` (path, required)

## `GET /v2/me`

Me


## `PUT /v2/me/role`

Choose Role


## `GET /v2/dashboards`

List Dashboards


## `POST /v2/dashboards`

Create Dashboard


## `GET /v2/dashboards/{dashboard_id}`

Get Dashboard

- `dashboard_id` (path, required)

## `PUT /v2/dashboards/{dashboard_id}`

Save Dashboard

- `dashboard_id` (path, required)

## `DELETE /v2/dashboards/{dashboard_id}`

Delete Dashboard

- `dashboard_id` (path, required)

## `POST /v2/dashboards/{dashboard_id}/copy`

Copy Dashboard

- `dashboard_id` (path, required)

## `GET /v2/me/assigned`

My Assigned

- `limit` (query)

## `GET /v2/me/engagements`

My Engagements


## `GET /v2/portfolio-overviews`

Portfolio Overviews


## `GET /v2/portfolio-overviews/{portfolio_id}`

Portfolio Overview

- `portfolio_id` (path, required)

## `GET /v2/report-templates`

Report Templates


## `GET /v2/reports`

List Reports


## `POST /v2/reports`

Create Report


## `GET /v2/reports/{report_id}`

Get Report

- `report_id` (path, required)

## `PUT /v2/reports/{report_id}`

Save Report

- `report_id` (path, required)

## `DELETE /v2/reports/{report_id}`

Delete Report

- `report_id` (path, required)

## `POST /v2/reports/{report_id}/summary/draft`

Draft Summary

- `report_id` (path, required)

## `POST /v2/reports/{report_id}/summary/review`

Review Summary

- `report_id` (path, required)

## `POST /v2/reports/{report_id}/runs`

Generate Report

- `report_id` (path, required)

## `GET /v2/reports/{report_id}/runs`

Report Runs

- `report_id` (path, required)

## `GET /v2/report-runs/{run_id}/pdf`

Run Pdf

- `run_id` (path, required)

## `GET /v2/report-runs/{run_id}/signature`

Run Signature

- `run_id` (path, required)

## `POST /v2/report-runs/{run_id}/links`

Create Link

- `run_id` (path, required)

## `GET /v2/report-runs/{run_id}/links`

Run Links

- `run_id` (path, required)

## `DELETE /v2/report-links/{link_id}`

Revoke Link

- `link_id` (path, required)

## Live progress (WebSocket)

`GET /scans/{scan_id}/ws` (not part of OpenAPI).

The first message authenticates, by the same rules as every other route:

- `{"token": "<token>"}`: the shared `SEKUROVA_API_TOKEN`, a scoped token, or a person's own token. Only
  the shared token may add `"org": "<organization id>"` to choose an organization; any other token
  always sees its own.
- `{}`: a browser signed in with a session cookie. The cookie counts only when the handshake's `Origin`
  is in `SEKUROVA_CORS_ORIGINS`, so another site's page cannot open the socket as the signed-in person.

The caller needs `scans:read` on the scan's project. Closes with `4401` when nothing authenticates, and
with `4404` when the scan does not exist or the caller may not read it (the two look the same).
