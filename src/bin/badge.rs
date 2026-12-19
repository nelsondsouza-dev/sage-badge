use std::process::ExitCode;

use sage_badge::error::BadgeError;

/// Exit codes: `0` success, `1` actionable refusal, `2` usage/transport error.
#[tokio::main]
async fn main() -> ExitCode {
    match sage_badge::cli::run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => report_error(&error),
    }
}

fn report_error(error: &anyhow::Error) -> ExitCode {
    if let Some(refusal) = error
        .downcast_ref::<BadgeError>()
        .and_then(BadgeError::refusal)
    {
        let rendered = serde_json::to_string(refusal).unwrap_or_else(|_| {
            format!(
                "{{\"code\":\"{}\",\"cause\":\"{}\",\"fix\":\"{}\"}}",
                refusal.code, refusal.cause, refusal.fix
            )
        });
        eprintln!("{rendered}");
        return ExitCode::from(1);
    }
    eprintln!("badge: {error:#}");
    ExitCode::from(2)
}
