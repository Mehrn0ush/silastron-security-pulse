#!/usr/bin/env bash
# Push the current HEAD to a branch, safe against a concurrent push: fetch, rebase onto the remote branch,
# push, and try again up to three times. A rebase conflict (someone changed the same file) fails at once
# and leaves the work tree clean. Nothing here changes repository settings or forces a push.
#
# If the remote branch does not exist yet (first push of an orphan state branch), push HEAD directly
# with no fetch/rebase — there is nothing to rebase onto.
#
# usage: push-with-retry.sh [branch]   (default: main)
set -uo pipefail

branch="${1:-main}"
remote="${REMOTE:-origin}"
max_attempts=3

# First creation: collect-malware.yml builds an orphan malware-state when the remote tip is absent.
# Fetching a missing ref would loop three times and leave the branch unpublished.
if ! git ls-remote --exit-code --heads "$remote" "$branch" >/dev/null 2>&1; then
  if git push "$remote" "HEAD:$branch"; then
    exit 0
  fi
  echo "first push of $branch failed" >&2
  exit 1
fi

for attempt in $(seq 1 "$max_attempts"); do
  git fetch --quiet "$remote" "$branch" || { echo "fetch failed (attempt $attempt)"; continue; }
  if ! git rebase "$remote/$branch"; then
    git rebase --abort || true
    echo "rebase onto $remote/$branch conflicts; not pushing" >&2
    exit 1
  fi
  if git push "$remote" "HEAD:$branch"; then
    exit 0
  fi
  echo "push rejected (attempt $attempt of $max_attempts)"
done

echo "giving up after $max_attempts attempts" >&2
exit 1
