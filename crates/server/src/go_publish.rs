//! `carrack go publish`: zips a module directory and uploads it to a Go
//! registry with `PUT <module>/@v/<version>.zip`.

use anyhow::{Context, bail};
use carrack_go::{gomod, modzip, path};
use reqwest::header;
use serde_json::Value;

use crate::cli::GoPublishArgs;

pub async fn run(args: GoPublishArgs) -> anyhow::Result<()> {
    let module = match args.module {
        Some(module) => module,
        None => {
            let go_mod = args.dir.join("go.mod");
            let text = std::fs::read_to_string(&go_mod).with_context(|| format!("reading {}", go_mod.display()))?;
            gomod::parse(&text).module.with_context(|| format!("{} has no module directive", go_mod.display()))?
        }
    };
    let (zip, omitted) = modzip::create_from_dir(&module, &args.version, &args.dir).map_err(anyhow::Error::msg)?;
    for file in &omitted {
        eprintln!("left out {file}");
    }
    if let Some(output) = &args.output {
        std::fs::write(output, &zip).with_context(|| format!("writing {}", output.display()))?;
        eprintln!("wrote {module}@{} ({} bytes) to {}", args.version, zip.len(), output.display());
        return Ok(());
    }
    let (Some(registry), Some(token)) = (args.registry, args.token) else {
        bail!("--registry and --token (or CARRACK_GO_REGISTRY and CARRACK_TOKEN) are required to publish");
    };
    let url = format!(
        "{}/{}/@v/{}.zip",
        registry.as_str().trim_end_matches('/'),
        path::escape(&module),
        path::escape(&args.version)
    );
    let response = reqwest::Client::builder()
        .user_agent(concat!("carrack/", env!("CARGO_PKG_VERSION")))
        .build()?
        .put(&url)
        .bearer_auth(token.trim())
        .header(header::CONTENT_TYPE, "application/zip")
        .body(zip)
        .send()
        .await
        .with_context(|| format!("uploading to {url}"))?;
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    if !status.is_success() {
        bail!("{url} answered {status}: {}", body.trim());
    }
    eprintln!("published {module}@{}", args.version);
    if let Ok(published) = serde_json::from_str::<Value>(&body)
        && let Some(lines) = published["go.sum"].as_array()
    {
        for line in lines.iter().filter_map(Value::as_str) {
            println!("{line}");
        }
    }
    Ok(())
}
