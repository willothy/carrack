# PyPI

A registry with `"format": "pypi"` is a Python package index for pip, uv, poetry, and twine. It serves the
[Simple Repository API](https://packaging.python.org/en/latest/specifications/simple-repository-api/) (PEP 503 HTML
and PEP 691 JSON) and takes uploads through the legacy upload API that twine, `uv publish`, and `poetry publish`
use. `scripts/pypi-e2e.sh` runs all four clients against it.

```sh
curl -X POST https://registry.example.com/api/v1/orgs/acme/registries \
  -H "Authorization: Bearer $CARRACK_TOKEN" -H 'content-type: application/json' \
  -d '{"slug": "py", "format": "pypi"}'
```

| URL (below `https://registry.example.com/pypi/acme/py`) | What it is |
| --- | --- |
| `/simple/` | The index: every project the caller can read |
| `/simple/{project}/` | A project's files, in HTML or JSON |
| `/files/{project}/{filename}` | A file; `{filename}.metadata` is a wheel's METADATA (PEP 658) |
| `/legacy/` | Uploads (`POST`, multipart) |
| `/projects/{project}/{version}/yank`, `/unyank` | Yank or unyank a release (`POST`) |
| `/projects/{project}/{version}` | Delete a release (`DELETE`) |

## Credentials

Every client sends HTTP basic auth with the username `__token__` and a Carrack token as the password, as on
PyPI; a bearer token works too. Reading needs `read` on the registry (public registries need nothing), uploading
`write`, yanking `write`, and deleting `delete`. Package globs in grants match the normalized project name
(`my-pkg` for `My_Pkg`). A private registry answers anonymous requests with `401` and
`WWW-Authenticate: Basic`, so pip falls back to its keyring or `.netrc`.

## Installing

pip and uv take the credentials in the index URL:

```sh
pip install --index-url "https://__token__:$CARRACK_TOKEN@registry.example.com/pypi/acme/py/simple/" my-package
uv pip install --index-url "https://__token__:$CARRACK_TOKEN@registry.example.com/pypi/acme/py/simple/" my-package
```

To keep the token out of the URL, put it in `~/.netrc` (pip and uv both read it):

```text
machine registry.example.com login __token__ password cky_...
```

and set `index-url = https://registry.example.com/pypi/acme/py/simple/` in `pip.conf` (or `PIP_INDEX_URL`).
Use `--extra-index-url` instead to keep pypi.org as well, which lets a public package with the same name win; a
pull-through cache of pypi.org (below) as the only index avoids that.

A uv project names the index in `pyproject.toml`, with the credentials in `UV_INDEX_ACME_USERNAME=__token__` and
`UV_INDEX_ACME_PASSWORD`:

```toml
[[tool.uv.index]]
name = "acme"
url = "https://registry.example.com/pypi/acme/py/simple/"
```

poetry takes a source, with the credentials in `POETRY_HTTP_BASIC_ACME_USERNAME=__token__` and
`POETRY_HTTP_BASIC_ACME_PASSWORD` (or `poetry config http-basic.acme __token__ <token>`):

```toml
[[tool.poetry.source]]
name = "acme"
url = "https://registry.example.com/pypi/acme/py/simple/"
priority = "primary"
```

## Publishing

```sh
TWINE_USERNAME=__token__ TWINE_PASSWORD=$CARRACK_TOKEN \
  twine upload --repository-url https://registry.example.com/pypi/acme/py/legacy/ dist/*
uv publish --publish-url https://registry.example.com/pypi/acme/py/legacy/ --token "$CARRACK_TOKEN"
poetry config repositories.acme https://registry.example.com/pypi/acme/py/legacy/
poetry publish -r acme -u __token__ -p "$CARRACK_TOKEN"
```

For twine, a `~/.pypirc` section works as well (`repository`, `username = __token__`, `password`).

Each upload is one file: a wheel (`.whl`) or an sdist named as PEP 625 requires (`my_pkg-1.0.tar.gz`: the
normalized name with underscores, the normalized version, and `.tar.gz`), which current build backends produce.
Carrack checks it before recording anything:

- the project name follows the core metadata rules, and the version is valid PEP 440;
- the filename's name normalizes to the project's and its version equals the upload's (`1.0` equals `1.0.0`), and
  `filetype` matches the extension;
- the file's SHA-256 matches `sha256_digest` when the client sends it, wherever it is in the form (`md5_digest`
  and `blake2_256_digest` are not checked);
- a wheel holds `{name}-{version}.dist-info/METADATA` whose `Name` and `Version` match; it is stored for PEP 658,
  and its `Requires-Python` is used when the upload sends none;
- the filename is new to the project and was never deleted from it. A second upload of a filename fails with
  `400 File already exists` (so `uv publish --check-url <index>` skips files already uploaded), and a deleted
  filename with `400 ... this filename has already been used`, as on PyPI.

Files are limited to 1 GiB (PyPI's default is 100 MB) and stream to storage as they arrive. The other form fields
are limited to 256, 1 MiB each and 2 MiB in all. Anonymous uploads are refused before the form is read, and the
token's grant is checked as soon as the `name` field arrives.

### From CI without a stored token

Trusted publishing (see the README) mints a short-lived Carrack token from the job's OIDC token, which twine and
`uv publish` send like any other. In GitHub Actions, with `permissions: id-token: write` and a trust policy that
grants `write` on the registry:

```yaml
- run: |
    jwt=$(curl -sH "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
      "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=https://registry.example.com" | jq -r .value)
    token=$(curl -s https://registry.example.com/auth/oidc/exchange -H 'content-type: application/json' \
      -d "{\"org\": \"acme\", \"token\": \"$jwt\"}" | jq -r .token)
    uv publish --publish-url https://registry.example.com/pypi/acme/py/legacy/ --token "$token"
```

(`uv publish --trusted-publishing` and `pypa/gh-action-pypi-publish`'s OIDC mode speak pypi.org's own token
exchange, which Carrack does not implement; use the exchange above.)

## Yanking and deleting

No Python client yanks or deletes, so these are Carrack's own routes, called with a token:

```sh
curl -X POST -u "__token__:$CARRACK_TOKEN" https://registry.example.com/pypi/acme/py/projects/my-package/1.2.0/yank \
  -d '{"reason": "breaks on Windows"}'
curl -X POST -u "__token__:$CARRACK_TOKEN" https://registry.example.com/pypi/acme/py/projects/my-package/1.2.0/unyank
curl -X DELETE -u "__token__:$CARRACK_TOKEN" https://registry.example.com/pypi/acme/py/projects/my-package/1.2.0
```

Yanking marks every file of the release (PEP 592): pip and uv skip it unless it is pinned with `==`, and show the
reason when they install it. Yanked files stay downloadable. Deleting removes every file of the release, and their
filenames can never be uploaded again; other filenames of that version can. The management API deletes one file:
`DELETE /api/v1/orgs/acme/registries/py/packages/my-package/versions/my_package-1.2.0-py3-none-any.whl`.

## The index

`/simple/{project}/` answers in the form the `Accept` header prefers (`?format=` overrides it):
`application/vnd.pypi.simple.v1+json`, `application/vnd.pypi.simple.v1+html`, or `text/html` with no `Accept`; anything
else is `406`. Pages are API version 1.1 and carry `Vary: Accept` and `Cache-Control: no-cache, private`, so a yank
reaches clients at once. Each file lists its `sha256` (in the URL fragment for HTML), `requires-python`
(`data-requires-python`), `core-metadata` and `dist-info-metadata` (`data-core-metadata`, PEP 714), `yanked`
(`data-yanked`), `size`, and `upload-time`; JSON pages also list the project's `versions` (PEP 700). Other
spellings of a name redirect to its normalized URL.

## Pull-through cache of pypi.org

```sh
curl -X POST https://registry.example.com/api/v1/orgs/acme/registries \
  -H "Authorization: Bearer $CARRACK_TOKEN" -H 'content-type: application/json' \
  -d '{"slug": "pypi-org", "format": "pypi", "upstream": {"url": "https://pypi.org/simple"}}'
pip install --index-url "https://__token__:$CARRACK_TOKEN@registry.example.com/pypi/acme/pypi-org/simple/" requests
```

The upstream is a PEP 691 JSON index's simple URL. Project pages are fetched as JSON, kept for the registry's
`ttl`, and served in either form with file URLs pointing at Carrack. A file is fetched from the URL the page names
(`files.pythonhosted.org`) the first time it is downloaded, checked against the page's SHA-256, and kept as an
ordinary version; a file that is larger than the page's `size` (or 1 GiB) is cut off and not kept. METADATA files
are served only when the page lists their SHA-256: they are fetched once (at most 16 MiB), checked against it
before they are stored, and kept; a page that lists metadata without a hash shows none. Project pages are read up to
64 MiB, and project names in request paths must be normalized names, so nothing else reaches the upstream URL.
With a `username` and `password`, requests to the upstream's own origin send them as basic auth (`__token__` when
there is no username); files on other hosts get none. `/simple/` lists only the projects cached so far.

## Not yet

- **PEP 740 attestations.** twine (`--attestations`) and `uv publish` may send an `attestations` field; Carrack
  checks that it is a JSON array and drops it, and pages carry no `provenance`. `crates/pypi/src/provenance.rs`
  describes the plan: verify the bundles against the registry's trust policies, store them with the file, and serve
  them from PEP 740's Integrity API.
- The JSON API (`/pypi/{project}/json`), XML-RPC search (`pip search`), and PyPI's own OIDC token exchange.
- Upstreams that serve only HTML (PEP 503) pages.
