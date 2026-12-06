#!/usr/bin/env bash
# Drives mvn, Gradle (Kotlin and Groovy DSL, maven-publish), and coursier against a fresh Carrack: deploy releases
# and snapshots, resolve them in fresh builds, refuse a read-only token, a wrong token, a redeployed release, and a
# deleted release's number, and build through a pull-through cache of Maven Central (every plugin mvn needs comes
# through it).
# Needs jq, java, mvn, gradle, a built carrack binary (cargo build -p carrack-server), and network access to Maven
# Central. coursier (cs) is optional.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
carrack=${CARRACK_BIN:-$root/target/debug/carrack}
port=${PORT:-5091}
central=${MAVEN_CENTRAL:-https://repo1.maven.org/maven2}
work=$(mktemp -d)
trap '{ kill "$server" && wait "$server"; } 2>/dev/null || true; rm -rf "$work"' EXIT

step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

token=$("$carrack" token generate)
CARRACK_DATA_DIR="$work/data" CARRACK_LISTEN="127.0.0.1:$port" CARRACK_PUBLIC_URL="http://localhost:$port" \
  CARRACK_BOOTSTRAP_TOKEN="$token" CARRACK_DEFAULT_ORG=acme "$carrack" >"$work/carrack.log" 2>&1 &
server=$!
for _ in $(seq 50); do curl -sf "localhost:$port/healthz" >/dev/null && break; sleep 0.2; done

api() {
  curl -sf -H "Authorization: Bearer $token" -H 'content-type: application/json' "$@"
}
base="http://localhost:$port"
api -X POST "$base/api/v1/orgs/acme/registries" -d '{"slug":"jvm","format":"maven"}' >/dev/null
api -X POST "$base/api/v1/orgs/acme/registries" \
  -d "{\"slug\":\"central\",\"format\":\"maven\",\"upstream\":{\"url\":\"$central\",\"ttl\":\"1h\"}}" >/dev/null
writer=$(api -X POST "$base/api/v1/orgs/acme/tokens" \
  -d '{"name":"writer","grants":[{"registries":"*","actions":["read","write"]}]}' | jq -r .secret)
reader=$(api -X POST "$base/api/v1/orgs/acme/tokens" \
  -d '{"name":"reader","grants":[{"registries":"*","actions":["read"]}]}' | jq -r .secret)
hosted="$base/maven/acme/jvm"
proxy="$base/maven/acme/central"
java -version 2>&1 | head -1; mvn -v | head -1; gradle -v | grep '^Gradle'

# mvn uses a local repository of its own under $work, so resolution really reaches Carrack.
settings() {
  local deploy_token=$1
  cat >"$work/settings.xml" <<EOF
<settings>
  <servers>
    <server><id>carrack</id><username>deployer</username><password>$deploy_token</password></server>
    <server><id>carrack-central</id><username>ci</username><password>$reader</password></server>
  </servers>
  <mirrors>
    <mirror><id>carrack-central</id><mirrorOf>central</mirrorOf><url>$proxy</url></mirror>
  </mirrors>
</settings>
EOF
}
settings "$writer"
mvn_() { mvn -B -ntp -s "$work/settings.xml" -Dmaven.repo.local="$work/m2" "$@"; }

library() {
  local version=$1 message=$2
  mkdir -p "$work/lib/src/main/java/com/acme/e2e"
  cat >"$work/lib/pom.xml" <<EOF
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.acme.e2e</groupId>
  <artifactId>lib</artifactId>
  <version>$version</version>
  <properties><maven.compiler.release>17</maven.compiler.release></properties>
  <distributionManagement>
    <repository><id>carrack</id><url>$hosted</url></repository>
    <snapshotRepository><id>carrack</id><url>$hosted</url></snapshotRepository>
  </distributionManagement>
  <build><plugins><plugin>
    <artifactId>maven-source-plugin</artifactId><version>3.3.1</version>
    <executions><execution><goals><goal>jar-no-fork</goal></goals></execution></executions>
  </plugin></plugins></build>
</project>
EOF
  cat >"$work/lib/src/main/java/com/acme/e2e/Lib.java" <<EOF
package com.acme.e2e;
public class Lib { public static String message() { return "$message"; } }
EOF
}

consumer() {
  local version=$1
  rm -rf "$work/app"
  mkdir -p "$work/app/src/main/java/app"
  cat >"$work/app/pom.xml" <<EOF
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.acme.e2e</groupId>
  <artifactId>app</artifactId>
  <version>0</version>
  <properties><maven.compiler.release>17</maven.compiler.release></properties>
  <repositories><repository><id>carrack</id><url>$hosted</url></repository></repositories>
  <dependencies>
    <dependency><groupId>com.acme.e2e</groupId><artifactId>lib</artifactId><version>$version</version></dependency>
    <dependency><groupId>org.apache.commons</groupId><artifactId>commons-lang3</artifactId><version>3.17.0</version></dependency>
  </dependencies>
</project>
EOF
  cat >"$work/app/src/main/java/app/App.java" <<'EOF'
package app;
public class App {
  public static void main(String[] args) {
    System.out.println(org.apache.commons.lang3.StringUtils.upperCase(com.acme.e2e.Lib.message()));
  }
}
EOF
  (cd "$work/app" && mvn_ -q compile dependency:build-classpath -Dmdep.outputFile=cp.txt >"$work/build.log" 2>&1 ||
    { cat "$work/build.log"; exit 1; }
    java -cp "target/classes:$(cat cp.txt)" app.App)
}

step "anonymous requests get a Basic challenge"
status=$(curl -s -o /dev/null -w '%{http_code}' "$hosted/com/acme/e2e/lib/maven-metadata.xml")
[ "$status" = 401 ] || fail "anonymous metadata returned $status"
curl -s -D - -o /dev/null "$hosted/" | grep -qi 'www-authenticate: Basic' || fail "no Basic challenge"

step "mvn deploy of a release, with every plugin fetched through the Central cache"
library 1.0.0 "hello from 1.0.0"
(cd "$work/lib" && mvn_ -q deploy)
curl -sf -u "x:$reader" "$hosted/com/acme/e2e/lib/maven-metadata.xml" | tee "$work/metadata.xml"
grep -q '<release>1.0.0</release>' "$work/metadata.xml" || fail "metadata lacks the release"
curl -sf -u "x:$reader" "$hosted/com/acme/e2e/lib/1.0.0/" | grep -q 'lib-1.0.0-sources.jar.sha256' ||
  fail "the version listing lacks the sources jar"
plugins=$(api "$base/api/v1/orgs/acme/registries/central/packages?q=maven-compiler-plugin" | jq '.packages | length')
[ "$plugins" -ge 1 ] || fail "the compiler plugin did not come through the cache"

step "a fresh mvn build resolves the release, and commons-lang3 through the cache"
rm -rf "$work/m2"
out=$(consumer 1.0.0); echo "$out"
[ "$out" = "HELLO FROM 1.0.0" ] || fail "unexpected output from 1.0.0"
curl -s -D - -o /dev/null -u "x:$reader" "$proxy/org/apache/commons/commons-lang3/3.17.0/commons-lang3-3.17.0.jar" |
  grep -qi 'x-carrack-cache: hit' || fail "commons-lang3 was not cached"

step "redeploying the release with other content is refused"
library 1.0.0 "changed after release"
if (cd "$work/lib" && mvn_ -q deploy >"$work/redeploy.log" 2>&1); then fail "redeploy succeeded"; fi
grep -q '409' "$work/redeploy.log" || { cat "$work/redeploy.log"; fail "unexpected redeploy error"; }

step "a read-only token and a wrong token cannot deploy"
library 1.0.1 "never"
settings "$reader"
if (cd "$work/lib" && mvn_ -q deploy >"$work/reader.log" 2>&1); then fail "the reader deployed"; fi
grep -q '403' "$work/reader.log" || { cat "$work/reader.log"; fail "expected 403 for the reader"; }
settings "cky_not_a_real_token"
if (cd "$work/lib" && mvn_ -q deploy >"$work/wrong.log" 2>&1); then fail "a wrong token deployed"; fi
grep -q '401' "$work/wrong.log" || { cat "$work/wrong.log"; fail "expected 401 for a wrong token"; }
settings "$writer"

step "mvn deploy of a snapshot, twice: unique builds, and the newest resolves"
library 1.1.0-SNAPSHOT "first snapshot"
(cd "$work/lib" && mvn_ -q deploy)
library 1.1.0-SNAPSHOT "second snapshot"
(cd "$work/lib" && mvn_ -q deploy)
curl -sf -u "x:$reader" "$hosted/com/acme/e2e/lib/1.1.0-SNAPSHOT/maven-metadata.xml" | tee "$work/snapshot.xml"
grep -q '<buildNumber>2</buildNumber>' "$work/snapshot.xml" || fail "expected build 2"
rm -rf "$work/m2/com/acme"
out=$(consumer 1.1.0-SNAPSHOT); echo "$out"
[ "$out" = "SECOND SNAPSHOT" ] || fail "expected the newest snapshot"

gradle_() { local dir=$1; shift; (cd "$dir" && gradle -q --no-daemon --gradle-user-home "$work/gradle-home" "$@"); }

step "gradle publish (Kotlin DSL), a release and a snapshot twice"
mkdir -p "$work/kts/src/main/java/com/acme/e2e"
echo 'rootProject.name = "gradle-kts"' >"$work/kts/settings.gradle.kts"
cat >"$work/kts/build.gradle.kts" <<EOF
plugins { \`java-library\`; \`maven-publish\` }
group = "com.acme.e2e"
version = providers.gradleProperty("v").get()
java { withSourcesJar() }
publishing {
  publications { create<MavenPublication>("lib") { from(components["java"]) } }
  repositories {
    maven {
      name = "carrack"
      url = uri("$hosted")
      isAllowInsecureProtocol = true
      credentials { username = "ci"; password = providers.gradleProperty("carrackToken").get() }
    }
  }
}
EOF
echo 'package com.acme.e2e; public class Kts { public static String name() { return "kts"; } }' \
  >"$work/kts/src/main/java/com/acme/e2e/Kts.java"
gradle_ "$work/kts" publish -Pv=1.0.0 -PcarrackToken="$writer"
gradle_ "$work/kts" publish -Pv=1.1.0-SNAPSHOT -PcarrackToken="$writer"
gradle_ "$work/kts" publish -Pv=1.1.0-SNAPSHOT -PcarrackToken="$writer"
curl -sf -u "x:$reader" "$hosted/com/acme/e2e/gradle-kts/1.1.0-SNAPSHOT/maven-metadata.xml" | tee "$work/kts.xml"
grep -q '<buildNumber>2</buildNumber>' "$work/kts.xml" || fail "expected Gradle's second build"
grep -q '<extension>module</extension>' "$work/kts.xml" || fail "Gradle module metadata missing"
if gradle_ "$work/kts" publish -Pv=1.0.1 -PcarrackToken="$reader" 2>"$work/gradle-reader.log"; then
  fail "the reader published with Gradle"
fi
grep -q '403' "$work/gradle-reader.log" || { cat "$work/gradle-reader.log"; fail "expected 403 from Gradle"; }

step "gradle publish (Groovy DSL), depending on lib resolved from Carrack"
mkdir -p "$work/groovy/src/main/java/com/acme/e2e"
echo "rootProject.name = 'gradle-groovy'" >"$work/groovy/settings.gradle"
cat >"$work/groovy/build.gradle" <<EOF
plugins { id 'java-library'; id 'maven-publish' }
group = 'com.acme.e2e'
version = '1.0.0'
repositories {
  maven {
    url = '$hosted'
    allowInsecureProtocol = true
    credentials { username = 'ci'; password = providers.gradleProperty('carrackToken').get() }
  }
}
dependencies { api 'com.acme.e2e:lib:1.0.0' }
publishing {
  publications { lib(MavenPublication) { from components.java } }
  repositories {
    maven {
      name = 'carrack'
      url = '$hosted'
      allowInsecureProtocol = true
      credentials { username = 'ci'; password = providers.gradleProperty('carrackToken').get() }
    }
  }
}
EOF
echo 'package com.acme.e2e; public class Groovy { public static String name() { return "groovy+" + Lib.message(); } }' \
  >"$work/groovy/src/main/java/com/acme/e2e/Groovy.java"
gradle_ "$work/groovy" publish -PcarrackToken="$writer"

if [ "${CARRACK_STORAGE_REDIRECTS:-off}" = on ]; then
  step "downloads redirect to the bucket (every build above already followed them)"
  jar="$hosted/com/acme/e2e/gradle-groovy/1.0.0/gradle-groovy-1.0.0.jar"
  status=$(curl -s -o /dev/null -w '%{http_code}' -u "x:$reader" "$jar")
  [ "$status" = 307 ] || fail "expected a redirect, got $status"
  [ "$(curl -s -o /dev/null -w '%{http_code}' -u "x:$reader" "$jar.sha1")" = 200 ] || fail "checksums are not served"
fi

step "a Gradle build resolves both, transitively, and the newest Gradle snapshot"
mkdir -p "$work/resolve"
echo 'rootProject.name = "resolve"' >"$work/resolve/settings.gradle.kts"
cat >"$work/resolve/build.gradle.kts" <<EOF
plugins { java }
repositories {
  maven {
    url = uri("$hosted")
    isAllowInsecureProtocol = true
    credentials { username = "ci"; password = providers.gradleProperty("carrackToken").get() }
  }
}
dependencies {
  implementation("com.acme.e2e:gradle-groovy:1.0.0")
  implementation("com.acme.e2e:gradle-kts:1.1.0-SNAPSHOT")
}
tasks.register("files") {
  val classpath = configurations.runtimeClasspath
  doLast { classpath.get().files.map { it.absolutePath }.sorted().forEach { println(it) } }
}
EOF
gradle_ "$work/resolve" files -PcarrackToken="$reader" | tee "$work/resolved.txt"
grep -q '/lib-1.0.0.jar$' "$work/resolved.txt" || fail "Gradle missed the transitive lib"
grep -q '/gradle-groovy-1.0.0.jar$' "$work/resolved.txt" || fail "Gradle missed gradle-groovy"
# Gradle keeps the -SNAPSHOT name in its cache; the content must be the newest build's.
newest=$(grep -A1 '<extension>jar</extension>' "$work/kts.xml" | grep -o '1\.1\.0-[0-9.]*-2' | head -1)
[ -n "$newest" ] || fail "no newest Gradle build in the snapshot metadata"
want=$(curl -sf -u "x:$reader" "$hosted/com/acme/e2e/gradle-kts/1.1.0-SNAPSHOT/gradle-kts-$newest.jar.sha1")
got=$(shasum -a 1 "$(grep '/gradle-kts-1.1.0-SNAPSHOT.jar$' "$work/resolved.txt")" | cut -d' ' -f1)
[ "$got" = "$want" ] || fail "Gradle resolved $got, not the newest build's $want"

if command -v cs >/dev/null; then
  step "coursier resolves from the hosted registry and through the cache"
  # coursier sends credentials only over https unless told otherwise.
  cat >"$work/coursier.properties" <<EOF
carrack.host=localhost
carrack.username=ci
carrack.password=$reader
carrack.https-only=false
carrack.auto=true
EOF
  export COURSIER_CACHE="$work/coursier"
  cs_() { cs fetch --credential-file "$work/coursier.properties" --no-default "$@"; }
  cs_ -r "$hosted" -r "$proxy" com.acme.e2e:gradle-groovy:1.0.0 | tee "$work/cs.txt"
  grep -q 'lib-1.0.0.jar' "$work/cs.txt" || fail "coursier missed lib"
  cs_ -r "$proxy" com.google.code.gson:gson:2.11.0 | grep -q 'gson-2.11.0.jar' ||
    fail "coursier missed gson through the cache"
fi

step "a deleted release no longer resolves and cannot be deployed again"
api -X DELETE "$base/api/v1/orgs/acme/registries/jvm/packages/com.acme.e2e:lib/versions/1.0.0" >/dev/null
rm -rf "$work/m2/com/acme"
if consumer 1.0.0 >"$work/deleted.log" 2>&1; then fail "a deleted release still resolved"; fi
grep -q 'com.acme.e2e:lib:jar:1.0.0' "$work/deleted.log" || { cat "$work/deleted.log"; fail "unexpected failure"; }
library 1.0.0 "hello again"
if (cd "$work/lib" && mvn_ -q deploy >"$work/tombstone.log" 2>&1); then fail "a deleted release was deployed again"; fi
grep -q '409' "$work/tombstone.log" || { cat "$work/tombstone.log"; fail "expected 409 for the deleted release"; }

echo
echo "maven e2e passed"
