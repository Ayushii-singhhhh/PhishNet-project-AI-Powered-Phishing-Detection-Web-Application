#!/usr/bin/env bash
# Opens a GitHub issue when the live site has a problem, and closes it when the site is well again.
# Needs SITE_URL, GH_REPO and GH_TOKEN.
set -euo pipefail

title="PhishNet needs attention"
problem="The site did not answer: $SITE_URL"

# The free server sleeps when nobody visits and needs about a minute to wake up.
for try in 1 2 3 4; do
  health=$(curl --silent --max-time 90 "$SITE_URL/api/health" || true)
  if [[ $health == *'"status":"ok"'* ]]; then
    problem=""
    break
  fi
  if ((try < 4)); then sleep 30; fi
done
if [[ $health == *'"saving":"failing"'* ]]; then
  problem="The site works, but new results are not being saved. The Neon database may be paused because its free monthly hours are used up."
fi

# Anyone can open an issue, so only one opened by this check counts.
issue=$(gh issue list --state open --limit 100 --json number,title,author \
  --jq "map(select(.title == \"$title\" and .author.is_bot)) | .[0].number // empty")

if [[ -n $problem && -z $issue ]]; then
  gh issue create --title "$title" --body "$problem

This issue closes by itself when the site is well again."
elif [[ -z $problem && -n $issue ]]; then
  gh issue close "$issue" --comment "The site is working again."
fi
echo "${problem:-The site is working.}"
