use ael_engine::{CheckOptions, Engine, EngineConfig};
use ael_model::Rule;
use ael_testkit::TestRepo;

fn repo_ignoring(path: &str) -> TestRepo {
    let repo = TestRepo::new();
    repo.spec(
        "kcl.mod",
        &format!(
            r#"[package]
name = "repo"
edition = "v0.13.3"
version = "0.1.0"

[dependencies]
ael = {{ path = ".gen/ael" }}
packs = {{ path = ".gen/packs" }}

[ael]
ignore = ["{path}"]
"#,
        ),
    );
    repo
}

fn assert_forbidden_imports(engine: &mut Engine, file: &str, expected: &[(u64, &str, &str)]) {
    let report = engine.check(&CheckOptions::default()).unwrap();
    assert!(
        report
            .diagnostics()
            .iter()
            .all(|diag| diag.rule != Rule::BindUnownedFile),
        "{report:?}"
    );
    assert_eq!(report.error_count(), expected.len(), "{report:?}");
    let mut findings: Vec<_> = report
        .diagnostics()
        .iter()
        .filter(|diag| diag.rule == Rule::ArchForbiddenDep)
        .collect();
    findings.sort_by_key(|diag| diag.loc.as_ref().unwrap().line);
    assert_eq!(findings.len(), expected.len(), "{report:?}");
    for (diag, &(line, target, route)) in findings.into_iter().zip(expected) {
        let loc = diag.loc.as_ref().unwrap();
        assert!(loc.file.ends_with(file), "{diag:?}");
        assert_eq!(loc.line, line, "{diag:?}");
        assert!(
            diag.message
                .contains(&format!("(component.{target}{route})")),
            "{diag:?}"
        );
    }
}

const KCL_IMPORTS: &str = "import ael\nimport ael.impl\nimport ael.ref";

/// Prefix a spec body with the `ael`, `ael.impl`, and `ael.ref` imports every fixture needs.
fn kcl(body: &str) -> String {
    format!("{KCL_IMPORTS}\n\n{body}")
}

#[test]
fn typescript_forbids_match_external_specifiers_at_package_boundaries() {
    let repo = TestRepo::new();
    repo.with_kcl_mod("repo", &[])
        .spec("system.k", &kcl(r#"
ael.Component("caller") {
    title = "Fixture", statement = "Caller."
    forbids = [
        ref.component("node_fs"), ref.component("processes"), ref.component("crypto"),
        ref.component("scoped"), ref.component("@aws-sdk/client-s3"), ref.component("express"),
        ref.component("secret"),
    ]
}
ael.Component("node_fs") { title = "Fixture", statement = "Files.", external = True, aliases = ["former_fs"] }
impl.Bind(ref.component("node_fs")) { packages = ["node:fs", "fs"] }
ael.Component("processes") { title = "Fixture", statement = "Processes.", external = True }
impl.Bind(ref.component("processes")) { packages = ["node:child_process"] }
ael.Component("crypto") { title = "Fixture", statement = "Cryptography.", external = True }
impl.Bind(ref.component("crypto")) { packages = ["node:crypto"] }
ael.Component("scoped") { title = "Fixture", statement = "Scoped package.", external = True }
impl.Bind(ref.component("scoped")) { packages = ["@scope/secret"] }
ael.Component("@aws-sdk/client-s3") { title = "Fixture", statement = "Storage.", external = True }
ael.Component("express") { title = "Fixture", statement = "HTTP.", external = True }
ael.Component("secret") { title = "Fixture", statement = "Internal secrets." }
impl.Bind(ref.component("caller")) { owns = [impl.glob("app/**")] }
impl.Bind(ref.component("secret")) { owns = [impl.glob("private/**")] }
"#))
        .write("app/fs.ts", "export const local = true;")
        .write("private/secret.ts", "export const secret = true;")
        .write(
            "app/main.ts",
            r#"import fs from 'node:fs';
import { readFile } from 'node:fs/promises';
import 'fs';
import 'fs/promises';
import('node:child_process');
import(`node:fs`);
export * from 'node:crypto';
import '@scope/secret/sub';
require('fs');
import '@aws-sdk/client-s3';
import '@aws-sdk/client-s3/subpath';
import 'express';
import 'hono/utils';
import 'zod';
import 'fs-extra';
import 'node:fs-extra';
import '@scope/secret-extra/sub';
import type { Stats } from 'node:fs';
import { type ReadStream } from 'fs';
type Crypto = typeof import('node:crypto');
export type { Stats } from 'node:fs';
function f(require: (s: string) => void) { require('fs'); }
import './fs';
import '/fs';
import '../../fs';
import { secret } from '../private/secret';
import 'former_fs';
"#,
        );
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    assert_forbidden_imports(
        &mut engine,
        "app/main.ts",
        &[
            (1, "node_fs", ""),
            (2, "node_fs", ""),
            (3, "node_fs", ""),
            (4, "node_fs", ""),
            (5, "processes", ""),
            (6, "node_fs", ""),
            (7, "crypto", ""),
            (8, "scoped", ""),
            (9, "node_fs", ""),
            (10, "@aws-sdk/client-s3", ""),
            (11, "@aws-sdk/client-s3", ""),
            (12, "express", ""),
            (26, "secret", ""),
        ],
    );
}

#[test]
fn go_forbids_distinguish_workspace_packages_from_external_package_prefixes() {
    let repo = TestRepo::new();
    repo.with_kcl_mod("repo", &[])
        .spec("system.k", &kcl(r#"
ael.Component("caller") {
    title = "Fixture", statement = "Caller."
    forbids = [ref.component("secret"), ref.component("os/exec"), ref.component("upstream")]
}
ael.Component("secret") { title = "Fixture", statement = "Secret." }
ael.Component("os/exec") { title = "Fixture", statement = "Command execution.", external = True }
ael.Component("upstream") {
    title = "Fixture", statement = "External packages."
    external = True
}
impl.Bind(ref.component("upstream")) { packages = ["github.com/forbidden/pkg", "example.com/app/internal/secret"] }
impl.Bind(ref.component("caller")) { owns = [impl.glob("cmd/**")] }
impl.Bind(ref.component("secret")) { owns = [impl.glob("internal/secret/**")] }
"#))
        .write("go.mod", "module example.com/app\n")
        .write("internal/secret/secret.go", "package secret\n")
        .write(
            "cmd/main.go",
            r#"package main
import "example.com/app/internal/secret"
import "os/exec"
import "github.com/forbidden/pkg/client"
import "github.com/forbidden/pkgextra"
import "fmt"
"#,
        );
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    assert_forbidden_imports(
        &mut engine,
        "cmd/main.go",
        &[(2, "secret", ""), (3, "os/exec", ""), (4, "upstream", "")],
    );
    repo.write("go.mod", "module example.com/new\n");
    assert_forbidden_imports(
        &mut engine,
        "cmd/main.go",
        &[(2, "upstream", ""), (3, "os/exec", ""), (4, "upstream", "")],
    );

    // Re-creating a matching manifest restores the workspace-local package match.
    repo.remove("go.mod");
    repo.write("go.mod", "module example.com/app\n");
    assert_forbidden_imports(
        &mut engine,
        "cmd/main.go",
        &[(2, "secret", ""), (3, "os/exec", ""), (4, "upstream", "")],
    );
}

#[test]
fn python_forbids_follow_ignored_barrels_and_match_external_modules() {
    let repo = repo_ignoring("gateway/__init__.py");
    repo.spec("system.k", &kcl(r#"
ael.Component("caller") {
    title = "Fixture", statement = "Caller."
    forbids = [ref.component("secret"), ref.component("subprocess"), ref.component("os"),
               ref.component("urllib"), ref.component("network"), ref.component("requests")]
}
ael.Component("secret") { title = "Fixture", statement = "Secret." }
ael.Component("subprocess") { title = "Fixture", statement = "Process execution.", external = True }
ael.Component("os") { title = "Fixture", statement = "OS.", external = True }
ael.Component("urllib") { title = "Fixture", statement = "HTTP.", external = True }
ael.Component("network") {
    title = "Fixture", statement = "Third-party networking."
    external = True
}
impl.Bind(ref.component("network")) { packages = ["httpx._client"] }
ael.Component("requests") { title = "Fixture", statement = "External requests.", external = True }
impl.Bind(ref.component("caller")) { owns = [impl.glob("app/**"), impl.glob("requests.py")] }
impl.Bind(ref.component("secret")) { owns = [impl.glob("internal/**")] }
"#))
        .write("gateway/__init__.py", "from internal.secret import hidden\n")
        .write("internal/secret.py", "def hidden():\n    return 1\n")
        .write("requests.py", "def get():\n    return 2\n")
        .write(
            "app/main.py",
            "from gateway import hidden\nfrom subprocess import run\nimport os.path\n\
             import urllib.request\nimport httpx._client\nfrom requests import get\nimport urllib3\n",
        );
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    assert_forbidden_imports(
        &mut engine,
        "app/main.py",
        &[
            (
                1,
                "secret",
                ", re-exported at `gateway/__init__.py:1` from `internal/secret.py`",
            ),
            (2, "subprocess", ""),
            (3, "os", ""),
            (4, "urllib", ""),
            (5, "network", ""),
        ],
    );
}

#[test]
fn c_forbids_follow_ignored_umbrella_headers_and_match_system_headers() {
    let repo = repo_ignoring("public.h");
    repo.spec(
        "system.k",
        &kcl(r#"
ael.Component("caller") {
    title = "Fixture", statement = "Caller."
    forbids = [ref.component("secret"), ref.component("threads"), ref.component("sys/socket.h")]
}
ael.Component("secret") { title = "Fixture", statement = "Secret." }
ael.Component("threads") { title = "Fixture", statement = "Threads.", external = True }
impl.Bind(ref.component("threads")) { packages = ["<pthread.h>"] }
ael.Component("sys/socket.h") { title = "Fixture", statement = "Sockets.", external = True }
impl.Bind(ref.component("caller")) { owns = [impl.glob("src/**"), impl.glob("pthread.h")] }
impl.Bind(ref.component("secret")) { owns = [impl.glob("internal/**")] }
"#),
    )
    .write("public.h", "#include \"internal/secret.h\"\n")
    .write("internal/secret.h", "int hidden(void);\n")
    .write("pthread.h", "int local_thread(void);\n")
    .write(
        "src/main.c",
        "#include \"public.h\"\n#include <pthread.h>\n#include <sys/socket.h>\n\
             #include \"pthread.h\"\n#include <stdint.h>\n#include <sys/socket.h.extra>\n",
    );
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    assert_forbidden_imports(
        &mut engine,
        "src/main.c",
        &[
            (
                1,
                "secret",
                ", re-exported at `public.h:1` from `internal/secret.h`",
            ),
            (2, "threads", ""),
            (3, "sys/socket.h", ""),
        ],
    );
}

fn forwarding_repo(ignored: &str, package: &str) -> TestRepo {
    let repo = repo_ignoring(ignored);
    repo.spec(
        "system.k",
        &format!(
            r#"import ael
import ael.impl
import ael.ref

ael.Component("caller") {{
    title = "Fixture", statement = "Caller."
    forbids = [ref.component("external")]
}}
ael.Component("external") {{
    title = "Fixture", statement = "External dependency."
    external = True
}}
impl.Bind(ref.component("external")) {{ packages = ["{package}"] }}
impl.Bind(ref.component("caller")) {{ owns = [impl.glob("app/**")] }}
"#,
        ),
    );
    repo
}

fn assert_forwarded_forbids(engine: &mut Engine, file: &str, expected: &[(u64, &str, &str)]) {
    let batch = engine.edit_contracts(&[file.to_owned()]).unwrap();
    let [ael_engine::contract::EditContractItem::Ok { contract, .. }] = batch.items.as_slice()
    else {
        panic!("{batch:?}");
    };
    assert!(contract.boundaries_enforced);
    assert_eq!(
        contract
            .forbids
            .iter()
            .map(|rule| rule.target.as_str())
            .collect::<Vec<_>>(),
        ["component.external"]
    );
    assert_forbidden_imports(engine, file, expected);
}

#[test]
fn typescript_forbids_follow_external_barrel_exports() {
    let repo = forwarding_repo("gateway/**", "node:fs");
    repo.write(
        "gateway/index.ts",
        "export { readFile } from 'node:fs';\nexport type { Stats } from 'node:fs';\n",
    )
    .write(
        "app/main.ts",
        "import { readFile } from '../gateway';\nimport type { Stats } from '../gateway';\n",
    );
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    assert_forwarded_forbids(
        &mut engine,
        "app/main.ts",
        &[(
            1,
            "external",
            ", re-exported at `gateway/index.ts:1` from `node:fs`",
        )],
    );
    repo.write(
        "gateway/index.ts",
        "export * from 'node:fs';\nexport const readFile = () => {};\n",
    )
    .write(
        "app/main.ts",
        "import { readFile, writeFile } from '../gateway';\nimport type { Stats } from '../gateway';\n",
    );
    assert_forwarded_forbids(
        &mut engine,
        "app/main.ts",
        &[(
            1,
            "external",
            ", re-exported at `gateway/index.ts:1` from `node:fs`",
        )],
    );
    repo.write("app/main.ts", "import { readFile } from '../gateway';\n");
    assert_forwarded_forbids(&mut engine, "app/main.ts", &[]);
}

#[test]
fn python_forbids_match_from_import_submodules() {
    let repo = forwarding_repo("urllib/**", "urllib.request");
    repo.write(
        "app/main.py",
        "import urllib.request\nfrom urllib import request\nfrom urllib import request as client\nfrom urllib import parse\n",
    );
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    assert_forbidden_imports(
        &mut engine,
        "app/main.py",
        &[
            (1, "external", ""),
            (2, "external", ""),
            (3, "external", ""),
        ],
    );
    repo.write("urllib/__init__.py", "request = object()\n")
        .write("urllib/request.py", "urlopen = object()\n");
    assert_forbidden_imports(&mut engine, "app/main.py", &[]);
}

#[test]
fn python_forbids_follow_barrel_reexports() {
    for (package, barrel, app, expected) in [
        (
            "urllib.request",
            "from urllib.request import urlopen\n__all__ = []\n",
            "from gateway import urlopen\nfrom gateway import *\n",
            (
                1,
                "external",
                ", re-exported at `gateway/__init__.py:1` from `urllib/request`",
            ),
        ),
        (
            "subprocess",
            "import subprocess\n__all__ = ['subprocess']\n",
            "from gateway import *\n",
            (
                1,
                "external",
                ", re-exported at `gateway/__init__.py:1` from `subprocess`",
            ),
        ),
    ] {
        let repo = forwarding_repo("gateway/**", package);
        repo.write("gateway/__init__.py", barrel)
            .write("app/main.py", app);
        let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
        assert_forwarded_forbids(&mut engine, "app/main.py", &[expected]);

        // A barrel that also defines the name locally forwards nothing.
        repo.write(
            "gateway/__init__.py",
            &format!("{barrel}def urlopen(): pass\ndef subprocess(): pass\n"),
        );
        assert_forwarded_forbids(&mut engine, "app/main.py", &[]);
    }
}

#[test]
fn c_forbids_follow_external_umbrella_includes_through_cycles() {
    let repo = forwarding_repo("gateway/**", "<stdint.h>");
    repo.write(
        "gateway/public.h",
        "#include <stdint.h>\n#include \"cycle.h\"\n",
    )
    .write("gateway/cycle.h", "#include \"public.h\"\n")
    .write("app/main.c", "#include \"../gateway/public.h\"\n");
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    assert_forwarded_forbids(
        &mut engine,
        "app/main.c",
        &[(
            1,
            "external",
            ", re-exported at `gateway/public.h:1` from `stdint.h`",
        )],
    );
    repo.write("gateway/public.h", "#include \"cycle.h\"\n")
        .write(
            "gateway/cycle.h",
            "#include \"public.h\"\n#include <stdint.h>\n",
        );
    assert_forwarded_forbids(
        &mut engine,
        "app/main.c",
        &[(
            1,
            "external",
            ", re-exported at `gateway/public.h:1` from `stdint.h`",
        )],
    );
}

const GO_REPLACEMENT: &str = "module example.com/old\n\nrequire example.com/new v0.0.0\nreplace example.com/new => ./deps/provider\n";
const GO_MAIN_MODULE: &str = "module example.com/new\n";

fn go_replacement_repo(forbidden: &str) -> TestRepo {
    let repo = TestRepo::new();
    repo.with_kcl_mod("repo", &[])
        .spec(
            "system.k",
            &format!(
                r#"import ael
import ael.impl
import ael.ref

ael.Component("caller") {{
    title = "Fixture", statement = "Caller."
    forbids = [ref.component("{forbidden}"), ref.component("external")]
}}
ael.Component("secret") {{ title = "Fixture", statement = "Secret." }}
ael.Component("provider") {{ title = "Fixture", statement = "Provider." }}
ael.Component("external") {{
    title = "Fixture", statement = "Remote dependency."
    external = True
}}
impl.Bind(ref.component("external")) {{ packages = ["example.com/new"] }}
impl.Bind(ref.component("caller")) {{ owns = [impl.glob("cmd/**")] }}
impl.Bind(ref.component("secret")) {{ owns = [impl.glob("private/**")] }}
impl.Bind(ref.component("provider")) {{ owns = [impl.glob("deps/provider/**")] }}
"#,
            ),
        )
        .write("go.mod", GO_REPLACEMENT)
        .write("deps/provider/go.mod", "module example.com/new\n")
        .write("deps/provider/private/provider.go", "package private\n")
        .write("private/secret.go", "package private\n")
        .write(
            "cmd/main.go",
            "package main\nimport _ \"example.com/new/private\"\n",
        );
    repo
}

#[test]
fn go_forbids_use_the_selected_replacement_owner_and_external_fallback() {
    let repo = go_replacement_repo("provider");
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    assert_forbidden_imports(&mut engine, "cmd/main.go", &[(2, "provider", "")]);
    repo.write(
        "go.mod",
        &GO_REPLACEMENT.replace("./deps/provider", "../provider"),
    );
    assert_forbidden_imports(&mut engine, "cmd/main.go", &[(2, "external", "")]);
}

#[test]
fn absolute_go_replacements_bind_to_the_selected_checkout_revision() {
    use ael_engine::{DiffTarget, GitRev};

    let mut repo = go_replacement_repo("provider");
    repo.write("go.mod", GO_MAIN_MODULE);
    let base = GitRev::parse(repo.commit("Allowed main-module package")).unwrap();
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    assert_forbidden_imports(&mut engine, "cmd/main.go", &[]);

    let provider = repo.root().canonicalize().unwrap().join("deps/provider");
    repo.write(
        "go.mod",
        &GO_REPLACEMENT.replace("./deps/provider", &format!("\"{}\"", provider.display())),
    );
    assert_forbidden_imports(&mut engine, "cmd/main.go", &[(2, "provider", "")]);
    let head = GitRev::parse(repo.commit("Forbidden checkout replacement")).unwrap();

    let outside = tempfile::tempdir().unwrap();
    std::fs::create_dir(outside.path().join("private")).unwrap();
    std::fs::write(outside.path().join("go.mod"), GO_MAIN_MODULE).unwrap();
    std::fs::write(
        outside.path().join("private/provider.go"),
        "package private\n",
    )
    .unwrap();
    repo.write(
        "go.mod",
        &GO_REPLACEMENT.replace(
            "./deps/provider",
            &format!("\"{}\"", outside.path().display()),
        ),
    );
    assert_forbidden_imports(&mut engine, "cmd/main.go", &[(2, "external", "")]);

    repo.remove("deps/provider/private/provider.go");
    let report = engine.diff(&base, &DiffTarget::Revision(head)).unwrap();
    assert!(report.has_breaking_changes(), "{report:?}");
    let [finding] = report.drift_findings.as_slice() else {
        panic!("{report:?}")
    };
    assert_eq!(finding.rule, Rule::ArchForbiddenDep);
    assert!(
        finding.message.contains("component.provider"),
        "{finding:?}"
    );
    let loc = finding.loc.as_ref().unwrap();
    assert_eq!(loc.file, std::path::Path::new("cmd/main.go"));
    assert_eq!(loc.line, 2);
}

#[test]
fn go_manifest_only_diff_gates_newly_forbidden_imports() {
    use ael_engine::{DiffTarget, GitRev};

    let mut repo = go_replacement_repo("secret");
    let base = GitRev::parse(repo.commit("Allowed local replacement")).unwrap();
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    repo.write("go.mod", GO_MAIN_MODULE);
    let worktree = engine.diff(&base, &DiffTarget::Worktree).unwrap();
    let head = GitRev::parse(repo.commit("Forbidden main-module package")).unwrap();
    let revision = engine
        .diff(&base, &DiffTarget::Revision(head.clone()))
        .unwrap();
    for report in [worktree, revision] {
        assert!(report.has_breaking_changes(), "{report:?}");
        let [finding] = report.drift_findings.as_slice() else {
            panic!("{report:?}")
        };
        assert_eq!(finding.rule, Rule::ArchForbiddenDep);
        assert!(finding.message.contains("component.secret"), "{finding:?}");
        let loc = finding.loc.as_ref().unwrap();
        assert_eq!(loc.file, std::path::Path::new("cmd/main.go"));
        assert_eq!(loc.line, 2);
    }
    let reverse = engine.diff(&head, &DiffTarget::Revision(base)).unwrap();
    assert!(reverse.drift_findings.is_empty(), "{reverse:?}");
    assert!(!reverse.has_breaking_changes(), "{reverse:?}");
}

#[test]
fn empty_kcl_package_shadowing_invalidates_warm_checks() {
    let repo = TestRepo::new();
    repo.with_kcl_mod("repo", &[])
        .spec("ext/labels.k", "text = \"A component.\"\n")
        .spec(
            "system.k",
            "import ael\nimport ext.labels\nael.Component(\"core\") { title = \"Fixture\", statement = labels.text }\n",
        );
    let config = || EngineConfig::new(repo.root());
    let mut warm = Engine::new(config()).unwrap();
    let shadow = repo.root().join(".ael/ext/labels");
    for shadowed in [false, true, false] {
        if shadowed {
            std::fs::create_dir(&shadow).unwrap();
        } else if shadow.exists() {
            std::fs::remove_dir(&shadow).unwrap();
        }
        let options = CheckOptions::default();
        let cold = Engine::new(config()).unwrap().check(&options).unwrap();
        assert_eq!(cold.error_count() > 0, shadowed, "{cold:?}");
        let warm = warm.check(&options).unwrap();
        assert_eq!(warm.passed(), cold.passed());
        assert_eq!(warm.diagnostics(), cold.diagnostics());
    }
}

#[test]
fn typescript_reexports_keep_external_origins_and_skip_type_only_bindings() {
    let repo = forwarding_repo("gateway/**", "node:fs");
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();

    // A star re-export keeps every package origin, so the value import is forbidden.
    repo.write(
        "gateway/index.ts",
        "export * from 'node:path';\nexport * from 'node:fs';\nexport const local = 1;\n",
    )
    .write(
        "app/main.ts",
        "import { readFile } from '../gateway';\nimport { local, type Stats } from '../gateway';\n",
    );
    assert_forwarded_forbids(
        &mut engine,
        "app/main.ts",
        &[(
            1,
            "external",
            ", re-exported at `gateway/index.ts:2` from `node:fs`",
        )],
    );

    // A named re-export forwards the value binding only, never the type-only one.
    repo.write(
        "gateway/index.ts",
        "export { type Stats, readFile } from 'node:fs';\nexport const local = 1;\n",
    )
    .write(
        "app/main.ts",
        "import { local, Stats } from '../gateway';\nimport { readFile } from '../gateway';\n",
    );
    assert_forwarded_forbids(
        &mut engine,
        "app/main.ts",
        &[(
            2,
            "external",
            ", re-exported at `gateway/index.ts:1` from `node:fs`",
        )],
    );
}

#[test]
fn python_forbidden_dep_message_names_the_dotted_module_path() {
    let repo = TestRepo::new();
    repo.with_kcl_mod("repo", &[])
        .spec(
            "system.k",
            &kcl(r#"
ael.Component("cli") {
    title = "Fixture", statement = "Command line."
    forbids = [ref.component("web")]
}
ael.Component("web") { title = "Fixture", statement = "Web server." }
impl.Bind(ref.component("cli")) { owns = [impl.glob("app/cli/**")] }
impl.Bind(ref.component("web")) { owns = [impl.glob("app/web/**")] }
"#),
        )
        .write("app/web/server.py", "def serve():\n    return 1\n")
        .write("app/web/routes.py", "def route():\n    return 2\n")
        .write("app/cli/main.py", "from app.web.server import serve\n")
        .write("app/cli/relative.py", "from ..web import routes\n");
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    let report = engine.check(&CheckOptions::default()).unwrap();
    let messages: Vec<_> = report
        .diagnostics()
        .iter()
        .filter(|diag| diag.rule == Rule::ArchForbiddenDep)
        .map(|diag| diag.message.as_str())
        .collect();
    assert!(
        messages.iter().any(|m| m.starts_with(
            "`app/cli/main.py` (component.cli) imports `app.web.server` (component.web)"
        )),
        "{messages:?}"
    );
    assert!(
        messages.iter().any(|m| m
            .starts_with("`app/cli/relative.py` (component.cli) imports `..web` (component.web)")),
        "{messages:?}"
    );
    assert!(
        messages.iter().all(|m| !m.contains(" import ")),
        "{messages:?}"
    );
}

#[test]
fn python_module_imports_forbid_only_the_attributes_the_importer_reads() {
    let repo = repo_ignoring("ignored/**");
    repo.spec(
        "system.k",
        r#"import ael
import ael.impl
import ael.ref

ael.Component("caller") {
    title = "Fixture", statement = "Caller."
    forbids = [ref.component("external")]
}
ael.Component("tools") { title = "Fixture", statement = "Tools." }
ael.Component("external") {
    title = "Fixture", statement = "External dependency."
    external = True
}
impl.Bind(ref.component("external")) { packages = ["subprocess"] }
impl.Bind(ref.component("caller")) { owns = [impl.glob("app/**")] }
impl.Bind(ref.component("tools")) { owns = [impl.glob("tools/**")] }
"#,
    )
    .write("tools/__init__.py", "")
    .write("tools/cli.py", "import subprocess\ndef run(): pass\n")
    .write("app/main.py", "from tools import cli\ncli.run()\n");
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    // `tools/cli.py` answers for its own `subprocess` import.
    assert_forbidden_imports(&mut engine, "app/main.py", &[]);
    repo.write(
        "app/main.py",
        "from tools import cli\ncli.subprocess.run()\n",
    );
    assert_forbidden_imports(
        &mut engine,
        "app/main.py",
        &[(
            1,
            "external",
            ", re-exported at `tools/cli.py:1` from `subprocess`",
        )],
    );
}

#[test]
fn python_type_checking_imports_forbid_local_modules_but_not_outside_packages() {
    let repo = repo_ignoring("ignored/**");
    repo.spec(
        "system.k",
        r#"import ael
import ael.impl
import ael.ref

ael.Component("caller") {
    title = "Fixture", statement = "Caller."
    forbids = [ref.component("external"), ref.component("secret")]
}
ael.Component("secret") { title = "Fixture", statement = "Secret." }
ael.Component("external") {
    title = "Fixture", statement = "External dependency."
    external = True
}
impl.Bind(ref.component("external")) { packages = ["subprocess"] }
impl.Bind(ref.component("caller")) { owns = [impl.glob("app/**")] }
impl.Bind(ref.component("secret")) { owns = [impl.glob("internal/**")] }
"#,
    )
    .write("internal/secret.py", "def hidden(): pass\n")
    .write(
        "app/main.py",
        "import typing as t\nfrom typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    \
         from subprocess import Popen\n    from internal.secret import hidden\n\
         if t.TYPE_CHECKING:\n    import subprocess\nelse:\n    import subprocess as runtime\n",
    );
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    assert_forbidden_imports(
        &mut engine,
        "app/main.py",
        &[(5, "secret", ""), (9, "external", "")],
    );
}

#[test]
fn live_python_project_manifests_change_import_routing() {
    let repo = TestRepo::new();
    repo.with_kcl_mod("repo", &[])
        .spec(
            "system.k",
            r#"import ael
import ael.impl
import ael.ref

ael.Component("caller") {
    title = "Fixture", statement = "Caller."
    forbids = [ref.component("secret")]
}
ael.Component("secret") { title = "Fixture", statement = "Secret." }
impl.Bind(ref.component("caller")) { owns = [impl.glob("app/**")] }
impl.Bind(ref.component("secret")) { owns = [impl.glob("libs/**")] }
"#,
        )
        .write("libs/secret/src/vault/__init__.py", "def hidden(): pass\n")
        .write("app/main.py", "from vault import hidden\n");
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    let expected = [(1, "secret", "")];
    assert_forbidden_imports(&mut engine, "app/main.py", &[]);
    repo.write(
        "libs/secret/pyproject.toml",
        "[project]\nname = \"vault\"\n",
    );
    assert_forbidden_imports(&mut engine, "app/main.py", &expected);
    repo.remove("libs/secret/pyproject.toml");
    assert_forbidden_imports(&mut engine, "app/main.py", &[]);
}

#[test]
fn python_manifest_only_diff_gates_newly_forbidden_imports() {
    use ael_engine::{DiffTarget, GitRev};

    let mut repo = TestRepo::new();
    repo.with_kcl_mod("repo", &[])
        .spec(
            "system.k",
            r#"import ael
import ael.impl
import ael.ref

ael.Component("caller") {
    title = "Fixture", statement = "Caller."
    forbids = [ref.component("secret")]
}
ael.Component("secret") { title = "Fixture", statement = "Secret." }
impl.Bind(ref.component("caller")) { owns = [impl.glob("app/**")] }
impl.Bind(ref.component("secret")) { owns = [impl.glob("libs/**")] }
"#,
        )
        .write("libs/secret/src/vault/__init__.py", "def hidden(): pass\n")
        .write("app/main.py", "from vault import hidden\n");
    let base = GitRev::parse(repo.commit("Unresolved package")).unwrap();
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    repo.write(
        "libs/secret/pyproject.toml",
        "[project]\nname = \"vault\"\n",
    );
    let worktree = engine.diff(&base, &DiffTarget::Worktree).unwrap();
    let head = GitRev::parse(repo.commit("Forbidden project package")).unwrap();
    let revision = engine
        .diff(&base, &DiffTarget::Revision(head.clone()))
        .unwrap();
    for report in [worktree, revision] {
        assert!(report.has_breaking_changes(), "{report:?}");
        let [finding] = report.drift_findings.as_slice() else {
            panic!("{report:?}")
        };
        assert_eq!(finding.rule, Rule::ArchForbiddenDep);
        assert!(finding.message.contains("component.secret"), "{finding:?}");
        let loc = finding.loc.as_ref().unwrap();
        assert_eq!(loc.file, std::path::Path::new("app/main.py"));
        assert_eq!(loc.line, 1);
    }
    let reverse = engine.diff(&head, &DiffTarget::Revision(base)).unwrap();
    assert!(reverse.drift_findings.is_empty(), "{reverse:?}");
}

#[test]
fn python_attribute_reads_added_below_an_import_gate_the_diff() {
    use ael_engine::{DiffTarget, GitRev};

    let mut repo = repo_ignoring("ignored/**");
    repo.spec(
        "system.k",
        r#"import ael
import ael.impl
import ael.ref

ael.Component("caller") {
    title = "Fixture", statement = "Caller."
    forbids = [ref.component("external")]
}
ael.Component("tools") { title = "Fixture", statement = "Tools." }
ael.Component("external") {
    title = "Fixture", statement = "External dependency."
    external = True
}
impl.Bind(ref.component("external")) { packages = ["subprocess"] }
impl.Bind(ref.component("caller")) { owns = [impl.glob("app/**")] }
impl.Bind(ref.component("tools")) { owns = [impl.glob("tools/**")] }
"#,
    )
    .write("tools/__init__.py", "")
    .write("tools/cli.py", "import subprocess\ndef run(): pass\n")
    .write("app/main.py", "from tools import cli\ncli.run()\n");
    let base = GitRev::parse(repo.commit("Reads a local function")).unwrap();
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    repo.write(
        "app/main.py",
        "from tools import cli\ncli.run()\ncli.subprocess.run()\n",
    );
    let worktree = engine.diff(&base, &DiffTarget::Worktree).unwrap();
    let head = GitRev::parse(repo.commit("Reads a forbidden module through it")).unwrap();
    let revision = engine.diff(&base, &DiffTarget::Revision(head)).unwrap();
    for report in [worktree, revision] {
        let [finding] = report.drift_findings.as_slice() else {
            panic!("{report:?}")
        };
        assert_eq!(finding.rule, Rule::ArchForbiddenDep);
        assert!(
            finding.message.contains("component.external"),
            "{finding:?}"
        );
        let loc = finding.loc.as_ref().unwrap();
        assert_eq!(loc.file, std::path::Path::new("app/main.py"));
        assert_eq!(loc.line, 1);
    }
}

#[test]
fn live_go_workspace_creation_and_deletion_change_import_routing() {
    let repo = TestRepo::new();
    repo.with_kcl_mod("repo", &[])
        .spec(
            "system.k",
            r#"import ael
import ael.impl
import ael.ref

ael.Component("caller") {
    title = "Fixture", statement = "Caller."
    forbids = [ref.component("secret")]
}
ael.Component("secret") { title = "Fixture", statement = "Secret." }
impl.Bind(ref.component("caller")) { owns = [impl.glob("app/**")] }
impl.Bind(ref.component("secret")) { owns = [impl.glob("lib/**")] }
"#,
        )
        .write("app/go.mod", "module example.com/app\n")
        .write(
            "app/main.go",
            "package main\nimport \"example.com/lib/secret\"\n",
        )
        .write("lib/go.mod", "module example.com/lib\n")
        .write("lib/secret/secret.go", "package secret\n");
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    assert_forbidden_imports(&mut engine, "app/main.go", &[]);
    repo.write("go.work", "go 1.22\n\nuse ./app\nuse ./lib\n");
    assert_forbidden_imports(&mut engine, "app/main.go", &[(2, "secret", "")]);
    repo.remove("go.work");
    assert_forbidden_imports(&mut engine, "app/main.go", &[]);
}

#[test]
fn pnpm_workspace_package_import_triggers_forbidden_dep_and_not_external() {
    let repo = TestRepo::non_git();
    repo.with_kcl_mod("repo", &[])
        .spec(
            "system.k",
            r#"import ael
import ael.impl
import ael.ref

ael.Component("engine") { title = "Engine", statement = "Simulation engine." }
ael.Component("client") {
    title = "Client", statement = "Game client."
    forbids = [ref.component("engine")]
}
impl.Bind(ref.component("engine")) { owns = [impl.glob("packages/engine/src/**")] }
impl.Bind(ref.component("client")) { owns = [impl.glob("apps/game/src/**")] }
"#,
        )
        .write(
            "pnpm-workspace.yaml",
            "packages:\n  - 'packages/*'\n  - 'apps/*'\n  - 'models/*'\n",
        )
        .write(
            "packages/engine/package.json",
            r#"{ "name": "@scf99/engine", "exports": { ".": "./src/index.ts" } }"#,
        )
        .write(
            "packages/engine/src/index.ts",
            "export function simulate() { return 42; }\n",
        )
        .write(
            "apps/game/src/view-state.ts",
            "import { simulate } from '@scf99/engine';\nimport React from 'react';\nexport const state = simulate();\n",
        );

    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    let report = engine.check(&CheckOptions::default()).unwrap();
    assert!(
        report.diagnostics().iter().any(|d| {
            d.rule == Rule::ArchForbiddenDep
                && d.loc
                    .as_ref()
                    .is_some_and(|l| l.file.to_string_lossy() == "apps/game/src/view-state.ts")
                && d.message.contains("component.engine")
        }),
        "expected arch/forbidden-dep on workspace import, got: {:?}",
        report.diagnostics()
    );

    let scan = engine.scan().unwrap();
    let external: Vec<&str> = scan
        .external_imports
        .items
        .iter()
        .flat_map(|g| g.imports.iter().map(String::as_str))
        .collect();
    assert!(
        !external.iter().any(|imp| imp.contains("@scf99/engine")),
        "workspace package should not appear in external imports: {external:?}"
    );
    assert!(
        external.contains(&"react"),
        "real external package should still appear in external imports: {external:?}"
    );
}

#[test]
fn zig_forbids_enforce_direct_barrel_and_external_boundaries_while_skipping_tests() {
    let repo = repo_ignoring("src/barrel.zig");
    repo.spec(
        "system.k",
        &kcl(r#"
ael.Component("caller") {
    title = "Caller", statement = "App caller."
    forbids = [ref.component("secret"), ref.component("zap")]
}
ael.Component("secret") { title = "Secret", statement = "Private Zig core." }
ael.Component("zap") { title = "Zap", statement = "External HTTP framework.", external = True }
impl.Bind(ref.component("caller")) { owns = [impl.glob("build.zig"), impl.glob("src/caller/**")] }
impl.Bind(ref.component("secret")) { owns = [impl.glob("src/secret/**")] }
"#),
    )
    .write(
        "build.zig",
        r#"
const std = @import("std");
pub fn build(b: *std.Build) void {
    _ = b.addModule("secret", .{ .root_source_file = b.path("src/secret/mod.zig") });
}
"#,
    )
    .write("src/secret/mod.zig", "pub fn token() u32 { return 42; }\n")
    .write(
        "src/barrel.zig",
        "pub const token = @import(\"secret/mod.zig\").token;\n",
    )
    .write(
        "src/caller/main.zig",
        r#"
const std = @import("std");
const secret = @import("secret");
const barrel = @import("../barrel.zig");
const zap = @import("zap");

pub fn run() u32 {
    _ = std;
    return secret.token() + barrel.token() + zap.port();
}

test "test block import does not fire arch/forbidden-dep" {
    const dev_secret = @import("secret");
    _ = dev_secret;
}
"#,
    );

    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    assert_forbidden_imports(
        &mut engine,
        "src/caller/main.zig",
        &[
            (3, "secret", ""),
            (
                4,
                "secret",
                ", re-exported at `src/barrel.zig:1` from `src/secret/mod.zig`",
            ),
            (5, "zap", ""),
        ],
    );
}
