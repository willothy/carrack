# Maven, Gradle, sbt, and coursier

A registry with `"format": "maven"` is a Maven 2 repository at `https://<host>/maven/<org>/<registry>`. Every
JVM build tool that reads Maven repositories works with it: mvn, Gradle (Kotlin and Groovy DSL), sbt, coursier, and
Bazel's `rules_jvm_external`.

```sh
curl -X POST https://registry.example.com/api/v1/orgs/acme/registries \
  -H "Authorization: Bearer $CARRACK_TOKEN" -H 'content-type: application/json' \
  -d '{"slug": "jvm", "format": "maven"}'
```

## Credentials

Clients send HTTP Basic auth: any username, and a Carrack token as the password. Maven and Gradle send credentials
only after a challenge, and Carrack answers anonymous requests to private registries with
`401` and `WWW-Authenticate: Basic realm="Carrack"`. Public registries allow anonymous reads. Deploying needs
`write` on the package; reading needs `read`. Grants match package names `groupId:artifactId`. Grant a group
with two globs, `"packages": ["com.acme:*", "com.acme.*:*"]`: the first covers every artifact of `com.acme`, the
second every artifact of its subgroups (`com.acme.tools`). Avoid `com.acme*`, which also matches the unrelated
group `com.acmecorp`.

From CI, trusted publishing (`POST /auth/oidc/exchange`) mints a short-lived token; use it as the password.

## mvn

`~/.m2/settings.xml` (or a `settings.xml` passed with `-s`):

```xml
<settings>
  <servers>
    <server>
      <id>acme-jvm</id>
      <username>ci</username>
      <password>${env.CARRACK_TOKEN}</password>
    </server>
  </servers>
</settings>
```

`pom.xml`:

```xml
<distributionManagement>
  <repository>
    <id>acme-jvm</id>
    <url>https://registry.example.com/maven/acme/jvm</url>
  </repository>
  <snapshotRepository>
    <id>acme-jvm</id>
    <url>https://registry.example.com/maven/acme/jvm</url>
  </snapshotRepository>
</distributionManagement>
<repositories>
  <repository>
    <id>acme-jvm</id>
    <url>https://registry.example.com/maven/acme/jvm</url>
  </repository>
</repositories>
```

Then `mvn deploy` publishes, and builds resolve from the same URL.

## Gradle

With the `maven-publish` plugin, in `build.gradle.kts`:

```kotlin
plugins { `java-library`; `maven-publish` }

repositories {
  maven {
    url = uri("https://registry.example.com/maven/acme/jvm")
    credentials { username = "ci"; password = System.getenv("CARRACK_TOKEN") }
  }
}

publishing {
  publications { create<MavenPublication>("lib") { from(components["java"]) } }
  repositories {
    maven {
      name = "carrack"
      url = uri("https://registry.example.com/maven/acme/jvm")
      credentials { username = "ci"; password = System.getenv("CARRACK_TOKEN") }
    }
  }
}
```

Or in `build.gradle`:

```groovy
plugins { id 'java-library'; id 'maven-publish' }

publishing {
  publications { lib(MavenPublication) { from components.java } }
  repositories {
    maven {
      url = 'https://registry.example.com/maven/acme/jvm'
      credentials { username = 'ci'; password = System.getenv('CARRACK_TOKEN') }
    }
  }
}
```

`gradle publish` deploys the jar, the POM, Gradle module metadata (`.module`), and any sources, javadoc, or
signature files.

## sbt and coursier

sbt:

```scala
resolvers += "acme-jvm" at "https://registry.example.com/maven/acme/jvm"
publishTo := Some("acme-jvm" at "https://registry.example.com/maven/acme/jvm")
credentials += Credentials("Carrack", "registry.example.com", "ci", sys.env("CARRACK_TOKEN"))
```

The realm must be `Carrack`, as the challenge names it. coursier takes credentials from `COURSIER_CREDENTIALS`:

```sh
export COURSIER_CREDENTIALS="registry.example.com ci:$CARRACK_TOKEN"
cs fetch -r https://registry.example.com/maven/acme/jvm com.acme:lib:1.0.0
```

## What Carrack does with a deploy

- **Packages and versions.** A package is `groupId:artifactId`. Each file is one `PUT`; the first file of a
  version publishes it (`version.publish`), later ones join it (`file.publish`, audited but not a webhook event).
  The version lists its files with their sizes and checksums, and its size counts each file once.
- **Metadata is generated.** `maven-metadata.xml` for the artifact (`versions`, `latest`, `release` by Maven's
  version order) and for each snapshot (the newest build, and the file each classifier and extension resolves to)
  is built from the versions on every request. Clients' own uploads of it are accepted and ignored, so concurrent
  deploys never overwrite each other's metadata.
- **Checksums.** `.md5`, `.sha1`, `.sha256`, and `.sha512` are served for every file and every generated metadata
  file. Checksum files a client uploads, and `X-Checksum-Sha1`/`-Sha256`/`-Md5`/`-Sha512` headers on a file's
  `PUT`, are checked against the content; a mismatch is refused with 400. mvn and Gradle upload a file's
  checksum files right after the file, so a disagreeing checksum file means the deploy sent a file it did not
  mean to: when the same token stored the file in the last 5 minutes, the file is removed (`file.delete` in the
  audit log, and the version drops out of the metadata if it was its only file) and the 400 says to deploy again.
  A file stored earlier, or by another token, stays, and the 400 says so.
- **Signatures.** `.asc` files are stored like any other file, with their own checksums.
- **Releases are immutable.** Uploading a file a release already has with other content is refused with 409; the
  same content again is accepted (mvn retries). The deploy that publishes a release has 10 minutes from its first
  file to send the rest; after that, or from another token, a release only gains classifier artifacts
  (`lib-1.0-sources.jar`, `lib-1.0-javadoc.jar`, any `-<classifier>` file) and `.asc` signatures. A new POM,
  Gradle `.module`, or main artifact (`lib-1.0.jar`, `lib-1.0.war`) on an existing release is refused with 409:
  deploy a new version.
- **Coordinates are case-sensitive, and unique ignoring case.** Deploying `com.Acme:Lib` when `com.acme:lib`
  exists is refused with 409, so a typo cannot create a look-alike artifact. `-` and `_` stay distinct
  (`lib-x` and `lib_x` are different artifacts).
- **Snapshots are mutable.** Under `1.0-SNAPSHOT/`, each timestamped build (`1.0-20261205.123456-1`) is its own
  version, and the tag `1.0-SNAPSHOT` names the newest build. Non-unique snapshots (`lib-1.0-SNAPSHOT.jar`, as
  sbt deploys them) are a version `1.0-SNAPSHOT` whose files may be replaced. A request for the non-unique name
  when only timestamped builds exist gets the newest build's file.
- **Deleting.** Versions and packages are deleted through the management API or the dashboard
  (`DELETE /api/v1/orgs/acme/registries/jvm/packages/com.acme:lib/versions/1.0`). A deleted release leaves a
  tombstone: deploying that version again is refused with 409, as Maven Central never lets a release change.
  Snapshot builds leave none.
- **Retention.** In Maven registries `keep_latest` and `max_age` judge releases, and `snapshot_keep_latest` and
  `snapshot_max_age` judge the builds of each snapshot (the newest build is tagged, so it is always kept):

  ```sh
  curl -X PUT https://registry.example.com/api/v1/orgs/acme/registries/jvm/retention \
    -H "Authorization: Bearer $CARRACK_TOKEN" -H 'content-type: application/json' \
    -d '{"snapshot_keep_latest": 5, "snapshot_max_age": "30d"}'
  ```

- **Limits.** A deploy is authorized before its body is read, and each file is capped at
  `CARRACK_MAVEN_FILE_LIMIT` (default 2 GiB) as it streams (413 past it). Checksum and metadata uploads are read
  up to 64 KiB. Paths are checked against the layout's grammar before anything is looked up: letters, digits, and
  `. _ - + ~` per segment, no `.` or `..` segments, no percent-encoding, and no dots inside group directories.
  Carrack parses no archives.
- **Listings.** Directories (`.../com/acme/`) list as HTML, for browsing and tools that expect them.
- **Downloads** are served as `application/octet-stream` (POMs and cached upstream metadata included), with
  `X-Content-Type-Options: nosniff`, `Content-Security-Policy: sandbox`, and `Content-Disposition: attachment`, so
  a deployed file never renders as a page of the registry. They redirect to presigned URLs with
  `CARRACK_STORAGE_REDIRECTS=on`, like other formats' artifacts; metadata and checksums are always served by
  Carrack.

## A cache of Maven Central

```sh
curl -X POST https://registry.example.com/api/v1/orgs/acme/registries \
  -H "Authorization: Bearer $CARRACK_TOKEN" -H 'content-type: application/json' \
  -d '{"slug": "central", "format": "maven", "upstream": {"url": "https://repo1.maven.org/maven2", "ttl": "10m"}}'
```

Send Maven's traffic for Central through it with a mirror in `settings.xml`:

```xml
<mirrors>
  <mirror>
    <id>acme-central</id>
    <mirrorOf>central</mirrorOf>
    <url>https://registry.example.com/maven/acme/central</url>
  </mirror>
</mirrors>
<servers>
  <server><id>acme-central</id><username>ci</username><password>${env.CARRACK_TOKEN}</password></server>
</servers>
```

In Gradle, list it in `repositories` (and in `pluginManagement.repositories` for plugins published to Central).

- `maven-metadata.xml` files are cached with the registry's TTL and revalidated with `If-None-Match`; while Central
  cannot be reached they are served stale, or built from the versions already cached.
- Files are fetched the first time they are asked for, checked as they stream against every `.sha1`, `.sha256`,
  and `.sha512` the upstream publishes, and kept as ordinary versions (`version.cache`, then `file.cache`, actor
  `system`). A file the upstream publishes none of those for is refused (502), never cached unverified, and so is
  one larger than `CARRACK_MAVEN_FILE_LIMIT` (default 2 GiB), by its `Content-Length` or as it streams.
- Metadata files are read up to 16 MiB and checksum files up to 4 KiB.
- Non-unique snapshot files (`lib-1.0-SNAPSHOT.jar`) change in place upstream, so caches do not fetch them;
  clients resolve snapshots through their metadata to timestamped builds, which are cached.
- A checksum asked for before its file (Gradle does this) is the upstream's, without fetching the file.
- Any Maven repository works as an upstream (a Nexus or Artifactory group, the Gradle plugin portal at
  `https://plugins.gradle.org/m2`), with `username` and `password` sent as Basic auth.
