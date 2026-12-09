#!/usr/bin/env bash
# Builds this plugin and publishes it as a GitHub release, with the plugin jar attached, so a
# Modcron server can install and update it from GitHub (Plugins tab, "Install from GitHub").
#
#   ./release.sh --version 0.1.1     set 0.1.1 in pom.xml in a commit of its own ("Version 0.1.1"),
#                                    build and release that commit as tag v0.1.1, push it to main,
#                                    then set the next snapshot (0.1.2-SNAPSHOT) in a second commit
#   ./release.sh                     release the version already in pom.xml as tag v<version>
#   ./release.sh --notes-file FILE   use FILE as the release notes (default: GitHub writes them
#                                    from the commits since the last release)
#   ./release.sh --dry-run           build and check everything, then say what would be released
#
# Extra Maven arguments go in MVN_ARGS, such as the local repository holding the Node API to build
# against: MVN_ARGS="-Dmaven.repo.local=$HOME/.m2-test" ./release.sh
#
# The plugin version, the repository and the rest of the plugin descriptor are read from the
# built jar's manifest, which the build writes from pom.xml, so the tagged commit's pom.xml always
# says the version released. --version sets it; without it, a snapshot version is refused.
# A version with a pre-release part (1.0.0-rc.1) becomes a GitHub pre-release, which servers do
# not take as the latest release.
#
# Needs Java 26 or newer, Maven, git, unzip and the GitHub CLI (gh), signed in with the right to
# create releases in this repository; and the Node API in the local Maven repository
# (the Node API is not published yet, so this repository cannot be built from outside). Runs from a clean checkout of main
# that is pushed.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

DRY_RUN=false
NOTES_FILE=""
SET_VERSION=""
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=true ;;
    --version) shift; SET_VERSION="${1:-}"; [ -n "$SET_VERSION" ] || { echo "--version needs a version" >&2; exit 2; } ;;
    --notes-file) shift; NOTES_FILE="${1:-}"; [ -f "$NOTES_FILE" ] || { echo "No notes file: $NOTES_FILE" >&2; exit 2; } ;;
    -h|--help) sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $1 (try --help)" >&2; exit 2 ;;
  esac
  shift
done

say() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
fail() { printf '\n\033[31mrelease.sh: %s\033[0m\n' "$*" >&2; exit 1; }

for tool in java mvn git gh unzip sha256sum; do
  command -v "$tool" >/dev/null 2>&1 || fail "'$tool' is not installed or not on the PATH."
done

# ---- the checkout
[ -z "$(git status --porcelain)" ] || fail "The checkout has changes; commit or stash them first."
BRANCH="$(git rev-parse --abbrev-ref HEAD)"
[ "$BRANCH" = "main" ] || fail "Release from main, not $BRANCH."
git fetch -q origin main
[ "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" ] \
  || fail "main is not the same as origin/main; pull or push first."
git fetch -q origin next
git merge-base --is-ancestor origin/main origin/next \
  || fail "next does not contain everything that is on main. Bring main's commits into next first (a merge of main into next, read by someone else), then release."
START="$(git rev-parse HEAD)"

# ---- the version, set in a commit of its own so the tag's pom.xml says it
pom_version() { sed -n '0,/<version>/s:.*<version>\(.*\)</version>.*:\1:p' pom.xml; }
set_pom_version() { sed -i "0,/<version>[^<]*<\/version>/s//<version>$1<\/version>/" pom.xml; }
if [ -n "$SET_VERSION" ]; then
  case "$SET_VERSION" in *SNAPSHOT*) fail "--version $SET_VERSION is a snapshot; give the version to release." ;; esac
  [[ "$SET_VERSION" =~ ^[0-9]+(\.[0-9]+){0,3}(-[0-9A-Za-z.-]+)?$ ]] \
    || fail "Version '$SET_VERSION' is not a version servers understand (such as 1.2.0 or 1.2.0-rc.1)."
  if [ "$(pom_version)" != "$SET_VERSION" ]; then
    set_pom_version "$SET_VERSION"
    [ "$(pom_version)" = "$SET_VERSION" ] || { git checkout -q pom.xml; fail "Could not set the version in pom.xml."; }
    git commit -q -m "Version $SET_VERSION" pom.xml
  fi
fi
# a dry run or a failure leaves main as it was
undo_version() { [ "$(git rev-parse HEAD)" = "$START" ] || git reset -q --hard "$START"; }
trap 'undo_version' EXIT
COMMIT="$(git rev-parse HEAD)"

# ---- the Node API this plugin compiles against must be fetchable: today only a machine that has
# built the Node API (mvn install) has it, so say so plainly instead of Maven's "artifact not found".
NODE_API_WANTED="$(sed -n 's:.*<modcron.node-api.version>\(.*\)</modcron.node-api.version>.*:\1:p' pom.xml | head -1)"
# older poms named it <modcron.version>
[ -n "$NODE_API_WANTED" ] || NODE_API_WANTED="$(sed -n 's:.*<modcron.version>\(.*\)</modcron.version>.*:\1:p' pom.xml | head -1)"
[ -n "$NODE_API_WANTED" ] || fail "pom.xml has no <modcron.node-api.version> property naming the Node API version."
read -r -a MVN_EXTRA <<< "${MVN_ARGS:-}"
if ! mvn -B -q ${MVN_EXTRA[@]+"${MVN_EXTRA[@]}"} dependency:get -Dtransitive=false ${NODE_API_REPO:+-DremoteRepositories="$NODE_API_REPO"} \
    -Dartifact="com.modcron:modcron-node-api:$NODE_API_WANTED" >/dev/null 2>&1; then
  fail "The Node API $NODE_API_WANTED (com.modcron:modcron-node-api) cannot be resolved. Install it from the
Releases page of https://github.com/modcron/modcron-node-api (its README says how), or set NODE_API_REPO to a
Maven repository that has it, or set <modcron.node-api.version> in pom.xml to a Node API version you have installed."
fi

# ---- build (with the tests)
say "Building"
mvn -B -q ${MVN_EXTRA[@]+"${MVN_EXTRA[@]}"} clean verify || fail "The build failed."

# The plugin jar: the one jar in target/ that is not sources, javadoc, tests or shade's original.
mapfile -t JARS < <(ls target/*.jar 2>/dev/null \
  | grep -v -e '/original-' -e '-sources\.jar$' -e '-javadoc\.jar$' -e '-tests\.jar$' || true)
[ "${#JARS[@]}" -eq 1 ] || fail "Expected exactly one plugin jar in target/, found: ${JARS[*]:-none}"
JAR="${JARS[0]}"

# ---- the descriptor, as the server will read it
# (manifest lines longer than 72 bytes continue on the next line after one space)
manifest() {
  unzip -p "$JAR" META-INF/MANIFEST.MF | tr -d '\r' | awk -v k="$1" '
    /^$/ { exit }   # the main attributes end at the first blank line
    /^ / { if (cur == k) val = val substr($0, 2); next }
    { cur = substr($0, 1, index($0, ":") - 1); if (cur == k) val = substr($0, length(k) + 3) }
    END { print val }'
}
ID="$(manifest Modcron-Plugin-Id)"
NAME="$(manifest Modcron-Plugin-Name)"
VERSION="$(manifest Modcron-Plugin-Version)"
NODE_API="$(unzip -p "$JAR" META-INF/modcron/node-api-version 2>/dev/null | tr -d '\r\n' || true)"
[ -n "$NODE_API" ] || NODE_API="$(manifest Modcron-Node-API-Version)"
REPOSITORY="$(manifest Modcron-Plugin-Repository)"
[ -n "$ID" ] && [ -n "$VERSION" ] && [ -n "$NODE_API" ] \
  || fail "$JAR has no complete plugin descriptor (Modcron-Plugin-Id and -Version in its manifest, and the Node API version)."
[ -n "$REPOSITORY" ] || fail "$JAR names no Modcron-Plugin-Repository; servers refuse a release without it."
case "$VERSION" in *SNAPSHOT*) fail "Version $VERSION is a snapshot; give the version to release with --version." ;; esac
[[ "$VERSION" =~ ^[0-9]+(\.[0-9]+){0,3}(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]] \
  || fail "Version '$VERSION' is not a version servers understand (such as 1.2.0 or 1.2.0-rc.1)."

ORIGIN="$(gh repo view --json nameWithOwner -q .nameWithOwner)"
[ "${ORIGIN,,}" = "${REPOSITORY,,}" ] \
  || fail "The jar names repository $REPOSITORY, but this checkout is $ORIGIN; servers would refuse it."

TAG="v$VERSION"
if git ls-remote --exit-code --tags origin "refs/tags/$TAG" >/dev/null 2>&1; then
  fail "Tag $TAG exists already: raise the version in pom.xml."
fi
if gh release view "$TAG" --repo "$REPOSITORY" >/dev/null 2>&1; then
  fail "GitHub release $TAG exists already."
fi

PRERELEASE=()
[[ "$VERSION" == *-* ]] && PRERELEASE=(--prerelease)
NOTES=(--generate-notes)
[ -n "$NOTES_FILE" ] && NOTES=(--notes-file "$NOTES_FILE")
SHA="$(sha256sum "$JAR" | cut -d' ' -f1)"
SUM="$JAR.sha256"
(cd "$(dirname "$JAR")" && sha256sum "$(basename "$JAR")") > "$SUM"

cat <<EOF

  Plugin:      $NAME ($ID)
  Version:     $VERSION${PRERELEASE:+ (pre-release)}
  Node API:    $NODE_API (recorded in the jar)
  Repository:  $REPOSITORY
  Tag:         $TAG at $COMMIT
  Jar:         $JAR ($(du -h "$JAR" | cut -f1), SHA-256 $SHA)
EOF

if $DRY_RUN; then
  undo_version
  echo
  echo "Dry run: nothing was released, and main is as it was."
  exit 0
fi

if [ "$COMMIT" != "$START" ]; then
  say "Pushing the version commit to main"
  git push -q origin HEAD:main \
    || fail "Could not push the version commit to main; nothing was released, and main is as it was."
fi
trap - EXIT

say "Creating GitHub release $TAG"
gh release create "$TAG" "$JAR" "$SUM" \
  --repo "$REPOSITORY" \
  --target "$COMMIT" \
  --title "$NAME $VERSION" \
  "${NOTES[@]}" \
  ${PRERELEASE[@]+"${PRERELEASE[@]}"}

# ---- the next snapshot, so a build from main is never taken for the release
if [ -n "$SET_VERSION" ] && [[ "$SET_VERSION" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
  NEXT="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.$((BASH_REMATCH[3] + 1))-SNAPSHOT"
  set_pom_version "$NEXT"
  git commit -q -m "Version $NEXT" pom.xml
  git push -q origin HEAD:main || echo "Could not push the $NEXT commit to main: push it yourself."
fi

echo
echo "Released $TAG. Servers that have $ID from $REPOSITORY see the update at their next check."
echo "Now put the commit that sets the next SNAPSHOT version on next (not on main): next must always contain what main has."
