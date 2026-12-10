// forensic - static, zero-dependency binary and file inspection engine
// Copyright (C) 2026 boredmeerkat
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

use crate::magic::{self, Format, TextKind};
use crate::par;
use crate::util::{find_sub, parse_version_token};

pub struct Lang {
    pub name: String,
    pub version: Option<String>,
    pub confidence: &'static str,
    pub evidence: Vec<String>,
}

pub struct Ctx<'a> {
    pub format: Format,
    pub scan: &'a [u8],
    pub symbols: &'a [String],
    pub needed: &'a [String],
    pub dylibs: &'a [String],
    pub comment: &'a [String],
    pub producer: &'a [String],
    pub is_go: bool,
    pub go_version: Option<&'a str>,
    pub clr: bool,
    pub dotnet_version: Option<&'a str>,
    pub class_major: Option<u16>,
    pub pyc_magic: Option<u16>,
    pub shebang: Option<&'a str>,
    pub lua_bytecode: Option<u8>,
    pub pe_imports: &'a [String],
}

struct Family {
    name: &'static str,
    markers: &'static [&'static str],
    sym_prefixes: &'static [&'static str],
    lib_patterns: &'static [&'static str],
    version_prefixes: &'static [&'static str],
}

const FAMILIES: &[Family] = &[
    Family {
        name: "rust",
        markers: &[
            "rust_begin_unwind",
            "RUST_BACKTRACE",
            "/rustc/",
            "core::panicking",
            "panicked at",
            "rust_panic",
            "rust_eh_personality",
            "library/std/src",
        ],
        sym_prefixes: &[
            "_ZN4core",
            "_ZN3std",
            "_ZN5alloc",
            "rust_begin_unwind",
            "rust_panic",
            "__rust_",
        ],
        lib_patterns: &[],
        version_prefixes: &["rustc version "],
    },
    Family {
        name: "go",
        markers: &[
            "runtime.goexit",
            "go:build",
            "runtime.main",
            "runtime/proc.go",
        ],
        sym_prefixes: &["runtime.", "_cgo_", "go.itab", "main.main"],
        lib_patterns: &[],
        version_prefixes: &["go1."],
    },
    Family {
        name: "python",
        markers: &[
            "Py_Initialize",
            "PyEval_",
            "PyGILState_",
            "_Py_Dealloc",
            "PyObject_",
            "PyUnicode_",
            "PyLong_FromLong",
            "PyImport_ImportModule",
        ],
        sym_prefixes: &[
            "Py_Initialize",
            "PyEval_",
            "PyGILState_",
            "PyObject_",
            "PyUnicode_",
            "PyLong_",
            "PyErr_",
            "PyImport_",
            "_Py_Dealloc",
            "Py_Finalize",
        ],
        lib_patterns: &[
            "python3",
            "python2",
            "libpython",
            "python3.dll",
            "python31",
            "python32",
        ],
        version_prefixes: &["Python ", "python3."],
    },
    Family {
        name: "javascript (node.js)",
        markers: &[
            "node::",
            "NODE_MODULE_VERSION",
            "node_module_register",
            "node.js",
        ],
        sym_prefixes: &["node::", "node_", "napi_", "v8::", "uv_"],
        lib_patterns: &["libnode", "node.dll", "libv8"],
        version_prefixes: &["Node.js v", "node v", "V8 version "],
    },
    Family {
        name: "php",
        markers: &["zend_", "php_request_startup", "PHP "],
        sym_prefixes: &["zend_", "php_", "_emalloc", "core_globals", "php_request"],
        lib_patterns: &["libphp", "php8", "php7"],
        version_prefixes: &["PHP ", "PHP/"],
    },
    Family {
        name: "ruby",
        markers: &[
            "ruby_init",
            "rb_define_class",
            "ruby 3.",
            "libruby",
            "rb_obj_alloc",
        ],
        sym_prefixes: &["ruby_", "rb_", "rb_define"],
        lib_patterns: &["libruby", "ruby3"],
        version_prefixes: &["ruby "],
    },
    Family {
        name: "perl",
        markers: &["Perl_", "perl v5", "libperl"],
        sym_prefixes: &["Perl_", "perl_"],
        lib_patterns: &["libperl", "perl5"],
        version_prefixes: &["perl v"],
    },
    Family {
        name: "haskell",
        markers: &["base_GHCzi", "libHS", "GHCzi"],
        sym_prefixes: &["base_GHCzi", "ghczm", "rts_", "stg_"],
        lib_patterns: &["libHS"],
        version_prefixes: &["GHC-"],
    },
    Family {
        name: "ocaml",
        markers: &["caml_", "caml_startup"],
        sym_prefixes: &["caml_", "camlprim"],
        lib_patterns: &["libcaml"],
        version_prefixes: &[],
    },
    Family {
        name: "erlang",
        markers: &["erts_", "erlang_", "beam_lib"],
        sym_prefixes: &["erts_", "erl_", "beam_"],
        lib_patterns: &["liberts", "beam.smp"],
        version_prefixes: &[],
    },
    Family {
        name: "dart",
        markers: &["dart::", "libdart"],
        sym_prefixes: &["dart::", "_Dart"],
        lib_patterns: &["libdart", "dart.dll"],
        version_prefixes: &[],
    },
    Family {
        name: "java",
        markers: &["java/lang/", "Ljava/lang/Object;", "jvm.dll"],
        sym_prefixes: &["Java_", "JNI_", "JVM_"],
        lib_patterns: &["libjvm.so", "libjvm.", "jvm.dll", "libjava.so", "libjava."],
        version_prefixes: &["OpenJDK ", "Java HotSpot"],
    },
    Family {
        name: "kotlin",
        markers: &["kotlin/", "kotlin.reflect", "Lkotlin/"],
        sym_prefixes: &["Java_kotlin", "kotlin_"],
        lib_patterns: &["libkotlin"],
        version_prefixes: &[],
    },
    Family {
        name: "scala",
        markers: &["scala/", "scala.collection", "Lscala/"],
        sym_prefixes: &["scala."],
        lib_patterns: &["libscala"],
        version_prefixes: &[],
    },
    Family {
        name: "swift",
        markers: &[
            "__swift5_",
            "swift_allocObject",
            "Swift version ",
            "$sSwift",
        ],
        sym_prefixes: &["$s", "swift_", "_$s", "Swift."],
        lib_patterns: &["libswiftCore", "libswift"],
        version_prefixes: &["Swift version ", "swiftlang-"],
    },
    Family {
        name: "objective-c",
        markers: &["_OBJC_CLASS_$_", "__objc_msgSend", "NSObject"],
        sym_prefixes: &["_OBJC_", "objc_msgSend", "$_OBJC"],
        lib_patterns: &["libobjc"],
        version_prefixes: &[],
    },
    Family {
        name: "zig",
        markers: &["zig_panic", "std.zig", "error.zig"],
        sym_prefixes: &["zig_", "__zig"],
        lib_patterns: &[],
        version_prefixes: &[],
    },
    Family {
        name: "lua",
        markers: &["lua_", "luaL_", "lua_pcall"],
        sym_prefixes: &["lua_", "luaL_", "luaopen_"],
        lib_patterns: &["liblua", "lua5", "lua-5"],
        version_prefixes: &["Lua 5"],
    },
];

pub fn marker_count(data: &[u8], needle: &str) -> usize {
    let n = needle.as_bytes();
    if n.is_empty() {
        return 0;
    }
    let mut count = 0usize;
    let mut pos = 0usize;
    while pos + n.len() <= data.len() {
        match find_sub(&data[pos..], n) {
            Some(i) => {
                count += 1;
                if count >= 64 {
                    return count;
                }
                pos += i + n.len();
            }
            None => break,
        }
    }
    count
}

fn version_after(data: &[u8], prefix: &str) -> Option<String> {
    let i = find_sub(data, prefix.as_bytes())?;
    parse_version_token(&data[i + prefix.len()..])
}

fn is_self_signature(scan: &[u8], pos: usize) -> bool {
    let from = pos.saturating_sub(2048);
    let to = (pos + 2048).min(scan.len());
    let window = &scan[from..to];
    let mut families = 0usize;
    for fam in FAMILIES {
        if fam
            .markers
            .iter()
            .any(|m| find_sub(window, m.as_bytes()).is_some())
        {
            families += 1;
            if families >= 3 {
                return true;
            }
        }
    }
    false
}

pub fn detect(ctx: &Ctx) -> Vec<Lang> {
    let mut langs: Vec<Lang> = Vec::new();
    let bounded: Vec<u8>;
    let scan: &[u8] = if ctx.scan.len() > 16 << 20 {
        const W: usize = 8 << 20;
        bounded = [&ctx.scan[..W], &ctx.scan[ctx.scan.len() - W..]].concat();
        &bounded
    } else {
        ctx.scan
    };

    if let Some(sh) = ctx.shebang {
        let (interp, ver) = magic::script_interpreter(sh);
        if !interp.is_empty() {
            langs.push(Lang {
                name: script_lang_name(&interp),
                version: ver,
                confidence: "high",
                evidence: vec![format!("shebang: {}", crate::util::clean(sh))],
            });
        }
    }

    if let Some(lua) = ctx.lua_bytecode {
        langs.push(Lang {
            name: "lua".into(),
            version: Some(format!("5.{}", lua.saturating_sub(0x50))),
            confidence: "high",
            evidence: vec!["Lua bytecode header".into()],
        });
    }

    if let Some(m) = ctx.pyc_magic {
        langs.push(Lang {
            name: "python".into(),
            version: Some(
                magic::python_version_for_magic(m)
                    .unwrap_or("unknown")
                    .to_string(),
            ),
            confidence: "high",
            evidence: vec!["Python bytecode magic".into()],
        });
    }

    if let Some(major) = ctx.class_major {
        let mut name = "java".to_string();
        if marker_count(scan, "kotlin/") > 0 || marker_count(scan, "kotlin.reflect") > 0 {
            name = "kotlin".into();
        } else if marker_count(scan, "scala/") > 0 {
            name = "scala".into();
        }
        langs.push(Lang {
            name,
            version: magic::java_class_version(major).map(|s| s.to_string()),
            confidence: "high",
            evidence: vec![format!("class file major version {major}")],
        });
    }

    if ctx.is_go {
        let version = ctx
            .go_version
            .map(|s| s.trim_start_matches("go").to_string())
            .or_else(|| version_after(scan, "go1.").map(|v| format!("1.{v}")));
        langs.push(Lang {
            name: "go".into(),
            version,
            confidence: "high",
            evidence: vec!["Go runtime / buildinfo".into()],
        });
    }

    if ctx.clr {
        langs.push(Lang {
            name: "c#/.net".into(),
            version: ctx.dotnet_version.map(|s| s.to_string()),
            confidence: "high",
            evidence: vec!["CLR metadata present".into()],
        });
    }

    let rust_comment = ctx
        .comment
        .iter()
        .chain(ctx.producer.iter())
        .find(|c| c.starts_with("rustc version "))
        .map(|c| c.trim_start_matches("rustc version ").to_string())
        .or_else(|| version_after(scan, "rustc version "));
    if let Some(v) = rust_comment {
        if !langs.iter().any(|l| l.name == "rust") {
            let mut evidence = vec![format!("rustc version {v}")];
            if let Some(hash) = rust_commit(scan) {
                evidence.push(format!("/rustc/{hash}"));
            }
            langs.push(Lang {
                name: "rust".into(),
                version: Some(v),
                confidence: "high",
                evidence,
            });
        }
    }

    let libs: Vec<&String> = ctx
        .needed
        .iter()
        .chain(ctx.dylibs.iter())
        .chain(ctx.pe_imports.iter())
        .collect();

    let known: Vec<&str> = langs.iter().map(|l| l.name.as_str()).collect();
    let family_langs: Vec<Option<Lang>> = if scan.len() >= (256 << 10) {
        par::par_map(FAMILIES.len(), |fi| {
            family_lang(&FAMILIES[fi], &known, &libs, scan, ctx)
        })
    } else {
        FAMILIES
            .iter()
            .map(|fam| family_lang(fam, &known, &libs, scan, ctx))
            .collect()
    };
    for lang in family_langs.into_iter().flatten() {
        langs.push(lang);
    }

    let cpp_evidence = {
        let mut ev: Vec<String> = Vec::new();
        let lib_cpp = libs
            .iter()
            .filter(|n| {
                let lower = n.to_ascii_lowercase();
                lower.contains("libstdc++")
                    || lower.contains("libc++")
                    || lower.starts_with("msvcp")
                    || lower.contains("vcruntime")
            })
            .count();
        if lib_cpp > 0 {
            ev.push("links C++ runtime".into());
        }
        let mangled = ctx
            .symbols
            .iter()
            .filter(|s| {
                s.starts_with("_Z") && !s.starts_with("_ZN4core") && !s.starts_with("_ZN3std")
            })
            .count();
        if mangled > 20 {
            ev.push(format!("{mangled} mangled C++ symbols"));
        }
        let scan_cpp = marker_count(scan, "GLIBCXX_") > 0 && marker_count(scan, "CXXABI_") > 0;
        if scan_cpp && lib_cpp > 0 {
            ev.push("C++ ABI versioned symbols".into());
        }
        ev
    };
    if !cpp_evidence.is_empty() && !langs.iter().any(|l| l.name == "c++") {
        langs.push(Lang {
            name: "c++".into(),
            version: None,
            confidence: "high",
            evidence: cpp_evidence,
        });
    }

    if langs.is_empty() {
        let native = match ctx.format {
            Format::Elf => Some("ELF binary"),
            Format::Pe => Some("PE binary"),
            Format::MachO | Format::MachOFat => Some("Mach-O binary"),
            Format::DosMz => Some("DOS binary"),
            _ => None,
        };
        if let Some(kind) = native {
            langs.push(Lang {
                name: "c/c++ (native)".into(),
                version: None,
                confidence: "low",
                evidence: vec![format!("{kind}, no runtime markers found")],
            });
        } else if ctx.format == Format::Text(TextKind::Script) {
            langs.push(Lang {
                name: "script".into(),
                version: None,
                confidence: "low",
                evidence: vec!["text script".into()],
            });
        }
    }

    langs
}

fn family_lang(
    fam: &Family,
    known: &[&str],
    libs: &[&String],
    scan: &[u8],
    ctx: &Ctx,
) -> Option<Lang> {
    if known.contains(&fam.name) {
        return None;
    }
    let lib_hits: Vec<&String> = libs
        .iter()
        .filter(|n| {
            let lower = n.to_ascii_lowercase();
            fam.lib_patterns.iter().any(|p| lower.contains(p))
        })
        .copied()
        .collect();
    let sym_hits: Vec<&String> = ctx
        .symbols
        .iter()
        .filter(|s| fam.sym_prefixes.iter().any(|p| s.starts_with(p)))
        .collect();

    let version = fam
        .version_prefixes
        .iter()
        .find_map(|p| version_after(scan, p))
        .map(|v| {
            if fam.name == "go" {
                format!("1.{v}")
            } else {
                v
            }
        });

    if !lib_hits.is_empty() {
        return Some(Lang {
            name: fam.name.into(),
            version,
            confidence: "high",
            evidence: vec![format!("links {}", crate::util::clean(lib_hits[0]))],
        });
    }
    if !sym_hits.is_empty() {
        let mut evidence = Vec::new();
        for s in sym_hits.iter().take(3) {
            evidence.push(format!("symbol {}", crate::util::clean(s)));
        }
        let strong = sym_hits.len() >= 3;
        return Some(Lang {
            name: fam.name.into(),
            version,
            confidence: if strong { "high" } else { "medium" },
            evidence,
        });
    }

    let mut hits: Vec<(String, usize, usize)> = Vec::new();
    for m in fam.markers {
        let n = marker_count(scan, m);
        if n > 0 {
            let pos = find_sub(scan, m.as_bytes()).unwrap_or(0);
            hits.push((m.to_string(), n, pos));
        }
    }
    let distinct = hits.len();
    let total: usize = hits.iter().map(|(_, n, _)| n).sum();
    if distinct >= 2 && total >= 6 {
        let artifact = hits
            .iter()
            .take(2)
            .any(|(_, _, pos)| is_self_signature(scan, *pos));
        if !artifact {
            return Some(Lang {
                name: fam.name.into(),
                version,
                confidence: "medium",
                evidence: hits
                    .iter()
                    .take(4)
                    .map(|(m, n, _)| format!("{m} x{n}"))
                    .collect(),
            });
        }
    }
    None
}

fn rust_commit(scan: &[u8]) -> Option<String> {
    let i = find_sub(scan, b"/rustc/")?;
    let rest = &scan[i + 7..];
    let hex: String = rest
        .iter()
        .take_while(|&&b| b.is_ascii_hexdigit())
        .map(|&b| b as char)
        .collect();
    if hex.len() >= 40 {
        Some(hex[..40].to_string())
    } else {
        None
    }
}

fn script_lang_name(interp: &str) -> String {
    if interp.starts_with("python") {
        "python".into()
    } else if interp.starts_with("php") {
        "php".into()
    } else if interp.starts_with("ruby") {
        "ruby".into()
    } else if interp.starts_with("perl") {
        "perl".into()
    } else if interp.starts_with("node") || interp == "deno" || interp == "bun" {
        "javascript (node.js)".into()
    } else if interp.starts_with("sh")
        || interp.starts_with("bash")
        || interp.starts_with("zsh")
        || interp.starts_with("dash")
        || interp.starts_with("ksh")
    {
        "shell".into()
    } else if interp.starts_with("lua") {
        "lua".into()
    } else if interp.contains("awk") {
        "awk".into()
    } else {
        interp.to_string()
    }
}

pub fn scan_banners(data: &[u8]) -> Vec<(String, String)> {
    const PATTERNS: &[(&str, &str)] = &[
        ("OpenSSL", "OpenSSL "),
        ("OpenSSL", "openssl-"),
        ("BoringSSL", "BoringSSL"),
        ("LibreSSL", "LibreSSL "),
        ("GnuTLS", "GnuTLS "),
        ("clang", "clang version "),
        ("GNU ld", "GNU ld "),
        ("LLD", "LLD "),
        ("zlib", "zlib "),
        ("libcurl", "libcurl/"),
        ("curl", "curl "),
        ("SQLite", "SQLite "),
        ("Zstandard", "Zstandard "),
        ("OpenSSH", "OpenSSH_"),
        ("libxml2", "libxml2 "),
        ("FreeType", "FreeType "),
        ("libpng", "libpng version "),
        ("OpenJDK", "OpenJDK "),
        ("GraalVM", "GraalVM"),
        ("protobuf", "libprotobuf "),
        ("ICU", "ICU "),
        ("nghttp2", "nghttp2/"),
        ("LLVM", "LLVM "),
        ("libssh2", "libssh2/"),
        ("libgit2", "libgit2 "),
        ("BusyBox", "BusyBox v"),
        ("GnuPG", "GnuPG "),
        ("libgcrypt", "Libgcrypt "),
        ("libarchive", "libarchive "),
        ("libjpeg", "libjpeg"),
        ("mruby", "mruby "),
        ("glibc", "GNU C Library"),
        ("musl", "musl libc ("),
    ];
    let data = &data[..data.len().min(8 << 20)];
    let scan_pat = |pi: usize| -> Vec<(String, String)> {
        let (label, prefix) = PATTERNS[pi];
        let mut found: Vec<(String, String)> = Vec::new();
        let mut pos = 0usize;
        let mut count = 0;
        while count < 4 && pos < data.len() {
            let Some(i) = find_sub(&data[pos..], prefix.as_bytes()) else {
                break;
            };
            let start = pos + i + prefix.len();
            if let Some(v) = parse_version_token(&data[start..]) {
                if !found.iter().any(|(l, vv)| l == label && vv == &v) {
                    found.push((label.to_string(), v));
                }
                count += 1;
            }
            pos = start.max(pos + 1);
        }
        found
    };
    let parts: Vec<Vec<(String, String)>> = if data.len() >= (256 << 10) {
        par::par_map(PATTERNS.len(), scan_pat)
    } else {
        (0..PATTERNS.len()).map(scan_pat).collect()
    };
    let mut out: Vec<(String, String)> = Vec::new();
    for part in parts {
        for (label, version) in part {
            if !out.iter().any(|(l, v)| l == &label && v == &version) {
                out.push((label, version));
            }
        }
    }
    out
}
