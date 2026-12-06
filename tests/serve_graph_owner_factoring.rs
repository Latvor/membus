use membus::cli::{parse_args, Command};

fn serve_args(extra: &[&str]) -> Vec<String> {
    [
        "serve",
        "--data-dir",
        "state",
        "--http-listen",
        "127.0.0.1:0",
    ]
    .iter()
    .chain(extra)
    .map(|arg| (*arg).to_owned())
    .collect()
}

#[test]
fn serve_defaults_to_the_legacy_inline_graph_layout() {
    let Command::Serve(serve) = parse_args(serve_args(&[])).unwrap() else {
        panic!("expected serve command");
    };
    assert!(!serve.graph_owner_factoring);
}

#[test]
fn serve_opts_in_to_graph_owner_factoring() {
    let Command::Serve(serve) = parse_args(serve_args(&["--graph-owner-factoring"])).unwrap()
    else {
        panic!("expected serve command");
    };
    assert!(serve.graph_owner_factoring);
}

#[test]
fn serve_usage_lists_the_graph_owner_factoring_flag() {
    for help in [vec!["serve", "--help"], vec!["--help"]] {
        let Command::Help(text) = parse_args(help).unwrap() else {
            panic!("expected help command");
        };
        assert!(text.contains("[--graph-owner-factoring]"), "{text}");
    }
}
