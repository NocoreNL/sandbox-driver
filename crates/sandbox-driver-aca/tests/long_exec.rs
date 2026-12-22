//! Live check that one exec can outlast ACA's 600 s `executeShellCommand`
//! cap (detached execution + bounded wait polls). Takes ~11 minutes and
//! provisions a billed sandbox, so it only runs with `ACA_LONG_EXEC_TEST=1`
//! plus the usual ACA env (see `conformance.rs`).

use std::env;
use std::time::Duration;

use sandbox_driver::{ExecSpec, SandboxProvider, SandboxSource, SandboxSpec, Termination};
use sandbox_driver_aca::provider::AcaProvider;

#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::print_stderr, reason = "skip notice is the test's evidence")]
async fn exec_outlasts_the_aca_600s_cap() {
    if env::var("ACA_LONG_EXEC_TEST").as_deref() != Ok("1") {
        eprintln!("skipping: set ACA_LONG_EXEC_TEST=1 to run the 11-minute live check");
        return;
    }
    let provider = AcaProvider::connect().await.expect("ACA creds");
    let spec = SandboxSpec::new(SandboxSource::Image {
        reference: "ubuntu".to_owned(),
    })
    .working_directory("/workspace");
    let sandbox = provider.create(&spec, None).await.expect("create");
    let result = sandbox
        .exec()
        .run(
            &ExecSpec::bash("sleep 650; echo survived; echo to-stderr >&2; exit 3")
                .timeout(Duration::from_secs(900)),
        )
        .await;
    let _ = sandbox.delete().await;
    let result = result.expect("exec");
    assert_eq!(result.termination, Termination::Exited);
    assert_eq!(result.exit_code, Some(3));
    assert_eq!(String::from_utf8_lossy(&result.stdout), "survived\n");
    assert_eq!(String::from_utf8_lossy(&result.stderr), "to-stderr\n");
    assert!(result.duration >= Duration::from_secs(650));
}
