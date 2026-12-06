//! Which part of the server a request is for, by its path: the `format`
//! label of HTTP metrics and the error shape of a rejection.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Surface {
    Oci,
    Npm,
    Cargo,
    Pypi,
    Maven,
    Go,
    LuaRocks,
    Api,
    Auth,
    Setup,
    Cloud,
    Scim,
    Health,
    Other,
}

impl Surface {
    pub fn of(path: &str) -> Self {
        match path.trim_start_matches('/').split('/').next().unwrap_or_default() {
            "v2" => Self::Oci,
            "npm" => Self::Npm,
            "cargo" => Self::Cargo,
            "pypi" => Self::Pypi,
            "maven" => Self::Maven,
            "go" => Self::Go,
            "luarocks" => Self::LuaRocks,
            "api" => Self::Api,
            "auth" => Self::Auth,
            "setup" => Self::Setup,
            "cloud" => Self::Cloud,
            "scim" => Self::Scim,
            "healthz" | "readyz" => Self::Health,
            _ => Self::Other,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Oci => "oci",
            Self::Npm => "npm",
            Self::Cargo => "cargo",
            Self::Pypi => "pypi",
            Self::Maven => "maven",
            Self::Go => "go",
            Self::LuaRocks => "luarocks",
            Self::Api => "api",
            Self::Auth => "auth",
            Self::Setup => "setup",
            Self::Cloud => "cloud",
            Self::Scim => "scim",
            Self::Health => "health",
            Self::Other => "other",
        }
    }

    /// The registry formats, whose clients stream content in request bodies.
    pub fn is_format(self) -> bool {
        matches!(self, Self::Oci | Self::Npm | Self::Cargo | Self::Pypi | Self::Maven | Self::Go | Self::LuaRocks)
    }
}

#[cfg(test)]
mod tests {
    use super::Surface;

    #[test]
    fn paths() {
        for (path, surface) in [
            ("/v2/", Surface::Oci),
            ("/v2", Surface::Oci),
            ("/v2/acme/containers/app/blobs/uploads/", Surface::Oci),
            ("/npm/acme/js/left-pad", Surface::Npm),
            ("/cargo/acme/crates/api/v1/crates/new", Surface::Cargo),
            ("/pypi/acme/py/legacy/", Surface::Pypi),
            ("/maven/acme/jvm/com/acme/lib/1.0/lib-1.0.jar", Surface::Maven),
            ("/go/acme/mods/example.com/m/@v/list", Surface::Go),
            ("/luarocks/acme/rocks/manifest-5.4", Surface::LuaRocks),
            ("/api/v1/orgs", Surface::Api),
            ("/auth/token", Surface::Auth),
            ("/scim/v2/acme/Users", Surface::Scim),
            ("/readyz", Surface::Health),
            ("/v2x", Surface::Other),
            ("/", Surface::Other),
        ] {
            assert_eq!(Surface::of(path), surface, "{path}");
        }
    }
}
