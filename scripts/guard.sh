#!/usr/bin/env bash
# Used by .github/workflows/guard.yml. Scans this repository on GitHub and opens an issue if something is found.
set -uo pipefail

repo="$GITHUB_REPOSITORY"
url="https://github.com/${repo}"
run_url="${url}/actions/runs/${GITHUB_RUN_ID}"
label="malware-alert"
failed=0

# scan_and_alert <subject> <sclone options...>: returns 0 only if everything was checked and is clean.
scan_and_alert() {
  local subject="$1" output code report title lead body existing
  shift
  output="$(mktemp)"
  NO_COLOR=1 "$HOME/.local/bin/sclone" scan "$url" "$@" >"$output" 2>&1
  code=$?
  cat "$output"
  [[ $code -eq 0 ]] && return 0

  # The report quotes untrusted text. Without backticks and @ it cannot leave the code block or notify other people.
  report="$(tr -d '`@' <"$output" | head -c 50000)"
  title="Malware alert: ${subject}"
  lead="sclone found something suspicious, or could not check everything, in ${subject}."
  [[ $code -ne 1 ]] && lead="sclone could not finish scanning ${subject}, so it has not been checked."
  body="@${GITHUB_REPOSITORY_OWNER} ${lead}

**Do not merge, check out or run it until you have read the report.**

\`\`\`text
${report}
\`\`\`

[Workflow run](${run_url})"

  gh label create "$label" --repo "$repo" --color B60205 --description "Opened by the malware guard" 2>/dev/null
  existing="$(gh issue list --repo "$repo" --state open --label "$label" --limit 100 --json number,title --jq ".[] | select(.title == \"${title}\") | .number" | head -n 1)"
  if [[ -n "$existing" ]]; then
    # Scheduled scans find the same problem again, so only pull request updates add a comment.
    if [[ -n "${HEAD_SHA:-}" ]]; then
      gh issue comment "$existing" --repo "$repo" --body "$body"
    fi
  else
    gh issue create --repo "$repo" --title "$title" --label "$label" --assignee "$GITHUB_REPOSITORY_OWNER" --body "$body"
  fi
  return 1
}

set_status() {
  gh api "repos/${repo}/statuses/${HEAD_SHA}" -f state="$1" -f context="Malware scan" -f description="$2" -f target_url="$run_url" --jq .state
}

if [[ -n "${HEAD_SHA:-}" ]]; then
  [[ "$HEAD_SHA" =~ ^[0-9a-f]{40,64}$ ]] || exit 1
  find_pulls() { gh api --paginate "repos/${repo}/pulls?state=open&per_page=100" --jq ".[] | select(.head.sha == \"${HEAD_SHA}\") | .number"; }
  pulls="$(find_pulls)" || exit 1
  if [[ -z "$pulls" ]]; then
    echo "No open pull request has this commit any more. A newer run covers it."
    exit 0
  fi
  for number in $pulls; do
    scan_and_alert "pull request #${number}" --pr "$number" || failed=1
  done
  # The scan reads the newest commit, so only report on HEAD_SHA if it is still the newest.
  if [[ "$(find_pulls)" != "$pulls" ]]; then
    echo "The pull request changed during the scan. A newer run covers it."
    exit 0
  fi
  if [[ $failed -eq 0 ]]; then
    set_status success "sclone found nothing suspicious" || exit 1
  else
    set_status failure "Suspicious or not fully checked. See the malware-alert issue"
  fi
else
  scan_and_alert "branches" --all-branches || failed=1
  # Also covers pull requests from forks whose tests are still waiting for approval.
  scan_and_alert "open pull requests" --prs || failed=1
fi
exit "$failed"
