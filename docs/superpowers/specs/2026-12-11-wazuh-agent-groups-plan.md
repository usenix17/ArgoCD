# Wazuh agent groups -- design and rollout plan

Status: draft for operator review (2026-12-11). Nothing in this plan has
been applied.

## Problem

Every Wazuh host agent sits only in the `default` group. The per-OS
group configs in `applications/wazuh/shared/<group>/agent.conf` (FIM, SCA,
extra log sources, the OpenBao audit rules) have therefore never reached
any host. Evidence: `agent_groups -l -g default` lists all nine host agents;
no OpenBao rule (100650-100655) has fired in the 60 days of retained alerts.
Only the five containerized Falco agents are grouped correctly, because they
re-enroll with `<groups>falco</groups>` on every pod start.

Root cause: group membership lives in the manager's `queue/db/global.db`.
The queue PVC was recreated on 2026-10-10 (commits 13f8cc0, 1fc0155) while
`client.keys` survived on the etc PVC, so existing agents reconnected with no
groups. Nothing re-asserts them: Home `roles/wazuh_agent` passes `-G` only at
first registration and never writes `<enrollment><groups>`, and authd's
force-replace (`key_mismatch=yes`, `wazuh-manager.yaml`) re-enrolls an agent
into `default`. The same loss can happen again on any queue rebuild or
re-enrollment.

## Goals

- Each host agent receives its OS group config, durably: a queue rebuild, a
  manager restart or an agent re-enrollment must not drop it.
- ipa9 (EL9) gets a group that fits it.
- Roll out without overloading the single-node indexer (2 GB heap, 71% used,
  148 shards, already 150-215k alerts / 220-300 MB a day).
- Remove the 136 never-connected stale registrations.

Non-goals: retuning rules or decoders; changing retention (60 days) unless
the rollout gate below trips; slimming hosts' local ossec.conf beyond what
the canary shows is needed.

## Decisions

Operator (2026-12-11):
- **ipa9:** new `rhel` group.
- **Home trees stay in FIM as written:** realtime `/home` on debian and
  arch hosts, `/Users` on macOS. The plan raises inotify limits where needed
  and watches the volume; it does not trim the configs.
- **Rollout:** one host first (beastyboi), then the rest.
- **Purge** the never-connected registrations.

Builder's calls (flag if wrong):
- **Every agent keeps `default` and adds its OS group** (`default,<os>`).
  `default` carries the rootcheck files (`rootkit_files.txt`,
  `rootkit_trojans.txt`) that local rootcheck points at, and the
  name-scoped blocks such as mimir's borgjason auth.log (ArgoCD #89).
- **Target membership:**

  | Agent | Groups |
  |---|---|
  | print, bork | default, debian |
  | vault | default, debian, openbao (as Home `host_vars/vault.starnix.net.yml` already says) |
  | selene | default, arch |
  | beastyboi, mimir, huginn | default, freebsd |
  | ipa9 | default, rhel |
  | Mac (finnmac) | default, macos |

- **Durability comes from the agents**, not the manager DB: each agent's
  local ossec.conf gets `<enrollment><groups>default,<os></groups>`, so any
  re-enrollment lands in the right groups. Membership is also set once on the
  manager (`agent_groups -a`) so it applies without waiting for one.
- `kubernetes-node` stays unused (Talos nodes run no host agent).

## Rollout

### Stage 0: prepare (no host changes)

1. ArgoCD PR:
   - Add `shared/rhel/agent.conf` and its `rhel.conf` copy in
     `wazuh-agent-groups.yaml`: `/var/log/secure`, `/var/log/messages`,
     `/var/log/dnf.log`, and the same sshd, sudoers, PAM, cron and
     `/root/.ssh` checks as the debian group, using paths that exist on EL9.
   - Add `rhel` to the `seed-agent-groups` loop.
   - Remove the stray root-owned `.wtest` file from `shared/debian` on the
     manager PVC.
   - Check: `verify-agent-conf` passes for every group, and `kubectl apply
     --dry-run=server`.
2. Home PR, `roles/wazuh_agent`:
   - Add a task that writes `<enrollment><groups>` into ossec.conf from
     `wazuh_agent_group`. Today the role never rewrites a working ossec.conf,
     so this is a narrow, idempotent edit of one block; it restarts the agent
     only when the block changes.
   - Make that task run on every OS the role sees: FreeBSD, Debian, Arch,
     and also RedHat and Darwin (which the role skips for installs today),
     without changing their install paths.
   - Set `wazuh_agent_group` defaults to `default,<os>`; vault keeps
     `default,debian,openbao`; ipa9 gets `default,rhel`.
   - Check: `--check --diff` on one host shows only the enrollment block.
3. Baseline: record indexer heap, daily alert count and index size, and
   per-agent alert counts for the 24 hours before Stage 1.

### Stage 1: canary (beastyboi, 24 h)

beastyboi is the lightest FreeBSD host, with no big trees in the freebsd
group's FIM set.

1. `agent_groups -a -i 014 -g freebsd` (it keeps `default`), then run the
   Home role against beastyboi for the enrollment block.
2. Verify: the agent's `merged.mg` holds the freebsd config;
   `/var/log/security` shows up in `ossec.log` "Analyzing file"; SCA results
   appear.
3. **Duplicate check:** the freebsd group repeats `auth.log`, `messages` and
   `cron`, which local ossec.conf already reads. Logcollector should skip
   them with "(1958) Log file is duplicated". Confirm that and confirm
   events are not doubled (one sshd failure produces one alert). If they are
   doubled, remove the duplicates from the group config before Stage 2.
4. **Gate:** continue only if the indexer heap stays under 85%, daily index
   growth stays under 1 GB, and beastyboi's alert rate settles back within
   2x its baseline after the first FIM scan.

### Stage 2: the rest, one at a time

Order, lightest first: huginn, mimir, print, vault (watch the OpenBao audit
rules start firing), ipa9 (new `rhel` group), bork, selene, the Mac.

- Before bork and selene (realtime `/home`, 828 GB and 428 GB): check
  `fs.inotify.max_user_watches` against the file counts under `/home` and
  raise it through Home if needed. Watch for syscheck's per-agent file limit
  (`file_limit`, default 100000 entries): if the FIM database reports
  hitting it, report back rather than raising it silently, since the
  operator chose to keep whole home trees.
- Before the Mac: it is not managed by Home's install path. Assign the group
  on the manager and add the enrollment block by hand or through the new
  task, then check `/Users` scanning load the same way.
- Apply the Stage 1 gate after each host. Pause and report if it trips.

### Stage 3: purge stale registrations

1. List never-connected agents (`agent_control -l` / the API's
   `status=never_connected`) and send the list to the operator.
2. Once the operator confirms the list, delete them through the manager API.
   Active agents and the Falco agents are untouched.

### Stage 4: close out

- Update `applications/wazuh/AGENTS.md`: the group table (with `rhel`), the
  `default,<os>` rule, and how enrollment groups keep membership.
- Move the mimir borgjason block from `default` into `freebsd` only if a
  name-scoped block there proves equivalent; otherwise leave it.
- Memory: update `reference_wazuh_agent_groups_lost`.

## Success criteria

- `agent_groups -s` shows each agent in its target groups.
- After a manager pod restart and a forced re-enrollment of one agent, the
  groups are still correct.
- Each group's distinctive source produces events: `/var/log/security` on
  FreeBSD, `apt/history.log` on Debian, `pacman.log` on Arch, the OpenBao
  audit rules on vault, `/var/log/secure` on ipa9.
- Indexer heap and daily volume stay within the Stage 1 gate for a week.
- No never-connected registrations remain.

## Risks

- **Indexer load** from the first FIM baselines on nine hosts, worst on the
  realtime home trees. Mitigated by one-host-at-a-time with the gate.
- **inotify exhaustion** on bork and selene from realtime `/home`.
- **whodata** needs auditd: active on selene, inactive on bork (falls back
  to realtime). The arch group's `audit/audit.log` source warns on hosts
  without it.
- **Realtime FIM on FreeBSD and macOS** is likely unsupported and falls back
  to the scheduled scan (unverified; confirm on the canary).
- **print on Debian 13** may lack rsyslog, so `auth.log`, `syslog` and
  `kern.log` would log file-not-found errors. Check before moving it.

## Open items for later (not in this plan)

- Is the agent name `vault` (not an FQDN) intended?
- Retention: if FIM volume holds above about 500 MB a day, revisit the 60-day
  ISM policy (`wazuh-retention.yaml`).
