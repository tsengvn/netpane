#!/usr/bin/env python3
"""Deterministic zero-dependency Xcode project generator for Netpane macOS Dual-Profile Edition.

Generates `macos/Netpane.xcodeproj/project.pbxproj` (objectVersion = 56 for Xcode 16 / CI compatibility)
and shared schemes `NetpaneMAS.xcscheme` and `NetpaneDirect.xcscheme`.

Usage:
  python3 macos/NetpaneApp/scripts/generate_xcodeproj.py          # write/update project
  python3 macos/NetpaneApp/scripts/generate_xcodeproj.py --check  # verify checked-in project matches
"""

from __future__ import annotations

import argparse
import os
import pathlib
import sys
import uuid

NAMESPACE = uuid.UUID("7f3b5c42-9c8e-4d1a-b6f0-5a2c9e1d4b88")
SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
APP_DIR = SCRIPT_DIR.parent
MACOS_DIR = APP_DIR.parent
XCODEPROJ_DIR = MACOS_DIR / "Netpane.xcodeproj"
SCHEMES_DIR = XCODEPROJ_DIR / "xcshareddata" / "xcschemes"

DEVELOPMENT_TEAM = os.environ.get("NETPANE_TEAM_ID", "").strip()
MARKETING_VERSION = "1.0.1"
BUILD_NUMBER = "101"


def pbx_id(key: str) -> str:
    return uuid.uuid5(NAMESPACE, key).hex[:24].upper()


def q(value: str) -> str:
    if value and all(c.isalnum() or c in "._/$" for c in value):
        return value
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def collect_swift_files(rel_dir: str) -> list[str]:
    base = MACOS_DIR / rel_dir
    files = sorted(p.relative_to(MACOS_DIR).as_posix() for p in base.glob("*.swift"))
    return files


def generate_pbxproj(development_team: str | None = None) -> str:
    team_id = DEVELOPMENT_TEAM if development_team is None else development_team
    core_sources = collect_swift_files("NetpaneApp/Sources/NetpaneCore")
    ext_sources = collect_swift_files("NetpaneApp/Sources/NetpaneProxyExtension")
    app_sources = collect_swift_files("NetpaneApp/Sources/Netpane")

    shared_resources = [
        "NetpaneApp/Resources/AppIcon.icns",
        "NetpaneApp/Resources/MenuBarPrism.png",
        "NetpaneApp/Resources/MenuBarPrism@2x.png",
        "NetpaneApp/Resources/NetpaneBadge.png",
    ]
    app_privacy = "NetpaneApp/Resources/Privacy/App/PrivacyInfo.xcprivacy"
    ext_privacy = "NetpaneApp/Resources/Privacy/Extension/PrivacyInfo.xcprivacy"

    extra_refs = [
        ("NetpaneApp/Info-Direct.plist", "text.plist.xml"),
        ("NetpaneApp/Info-MAS.plist", "text.plist.xml"),
        ("NetpaneApp/Entitlements/NetpaneMAS.entitlements", "text.plist.entitlements"),
        ("NetpaneApp/Entitlements/NetpaneProxyExtension.entitlements", "text.plist.entitlements"),
        ("NetpaneApp/Entitlements/NetpaneDirect.entitlements", "text.plist.entitlements"),
        ("NetpaneApp/Sources/NetpaneProxyExtension/Info.plist", "text.plist.xml"),
        ("NetpaneApp/Sources/CNetpaneFFI/module.modulemap", "sourcecode.module-map"),
        ("../crates/netpane-ffi/include/netpane_ffi.h", "sourcecode.c.h"),
    ]

    frameworks = [
        "AppKit.framework",
        "CoreFoundation.framework",
        "Network.framework",
        "NetworkExtension.framework",
        "Security.framework",
        "ServiceManagement.framework",
        "SwiftUI.framework",
        "SystemConfiguration.framework",
    ]

    file_refs: dict[str, str] = {}
    build_files: list[tuple[str, str, str, str | None]] = []

    def add_file_ref(path: str, file_type: str | None = None, source_tree: str = "<group>") -> str:
        ref_id = pbx_id(f"fileref:{path}")
        if ref_id in file_refs:
            return ref_id
        name = pathlib.Path(path).name
        if file_type is None:
            if path.endswith(".swift"):
                file_type = "sourcecode.swift"
            elif path.endswith(".png"):
                file_type = "image.png"
            elif path.endswith(".icns"):
                file_type = "image.icns"
            elif path.endswith(".xcprivacy"):
                file_type = "text.plist.xml"
            elif path.endswith(".a"):
                file_type = "archive.ar"
            else:
                file_type = "text"
        file_refs[ref_id] = (
            f'\t\t{ref_id} /* {name} */ = {{isa = PBXFileReference; '
            f'lastKnownFileType = {file_type}; name = {q(name)}; '
            f'path = {q(path)}; sourceTree = {q(source_tree)}; }};'
        )
        return ref_id

    def add_build_file(tag: str, ref_id: str, name: str, settings: str | None = None) -> str:
        bf_id = pbx_id(f"buildfile:{tag}:{ref_id}")
        build_files.append((bf_id, ref_id, name, settings))
        return bf_id

    # Product refs
    prod_core = pbx_id("product:NetpaneCore")
    prod_ext = pbx_id("product:NetpaneProxyExtension")
    prod_mas = pbx_id("product:NetpaneMAS")
    prod_direct = pbx_id("product:NetpaneDirect")

    file_refs[prod_core] = (
        f"\t\t{prod_core} /* libNetpaneCore.a */ = {{isa = PBXFileReference; "
        "explicitFileType = archive.ar; includeInIndex = 0; path = libNetpaneCore.a; sourceTree = BUILT_PRODUCTS_DIR; };"
    )
    file_refs[prod_ext] = (
        f"\t\t{prod_ext} /* NetpaneProxyExtension.appex */ = {{isa = PBXFileReference; "
        'explicitFileType = "wrapper.app-extension"; includeInIndex = 0; path = NetpaneProxyExtension.appex; sourceTree = BUILT_PRODUCTS_DIR; };'
    )
    file_refs[prod_mas] = (
        f"\t\t{prod_mas} /* Netpane.app */ = {{isa = PBXFileReference; "
        "explicitFileType = wrapper.application; includeInIndex = 0; path = Netpane.app; sourceTree = BUILT_PRODUCTS_DIR; };"
    )
    file_refs[prod_direct] = (
        f"\t\t{prod_direct} /* Netpane.app */ = {{isa = PBXFileReference; "
        "explicitFileType = wrapper.application; includeInIndex = 0; path = Netpane.app; sourceTree = BUILT_PRODUCTS_DIR; };"
    )

    # Frameworks
    fw_refs: dict[str, str] = {}
    for fw in frameworks:
        fw_refs[fw] = add_file_ref(f"System/Library/Frameworks/{fw}", "wrapper.framework", "SDKROOT")
    ffi_lib_ref = add_file_ref("../target/release/libnetpane_ffi.a", "archive.ar", "<group>")

    # Source & Resource refs
    core_refs = [(p, add_file_ref(p)) for p in core_sources]
    ext_refs = [(p, add_file_ref(p)) for p in ext_sources]
    app_refs = [(p, add_file_ref(p)) for p in app_sources]
    res_refs = [(p, add_file_ref(p)) for p in shared_resources]
    app_priv_ref = add_file_ref(app_privacy, "text.plist.xml")
    ext_priv_ref = add_file_ref(ext_privacy, "text.plist.xml")
    extra_ref_ids = [add_file_ref(p, ft) for p, ft in extra_refs]

    # Build files per target
    core_src_bfs = [add_build_file("core", rid, pathlib.Path(p).name) for p, rid in core_refs]
    ext_src_bfs = [add_build_file("ext", rid, pathlib.Path(p).name) for p, rid in ext_refs]
    mas_src_bfs = [add_build_file("mas", rid, pathlib.Path(p).name) for p, rid in app_refs]
    dir_src_bfs = [add_build_file("dir", rid, pathlib.Path(p).name) for p, rid in app_refs]

    ext_res_bfs = [add_build_file("ext-res", ext_priv_ref, "PrivacyInfo.xcprivacy")]
    mas_res_bfs = [add_build_file("mas-res", rid, pathlib.Path(p).name) for p, rid in res_refs]
    mas_res_bfs.append(add_build_file("mas-res", app_priv_ref, "PrivacyInfo.xcprivacy"))
    dir_res_bfs = [add_build_file("dir-res", rid, pathlib.Path(p).name) for p, rid in res_refs]

    ext_fws = ["NetworkExtension.framework", "Network.framework", "Security.framework", "SystemConfiguration.framework", "CoreFoundation.framework"]
    app_fws = ["AppKit.framework", "SwiftUI.framework", "NetworkExtension.framework", "Network.framework", "Security.framework", "ServiceManagement.framework", "SystemConfiguration.framework", "CoreFoundation.framework"]

    ext_fw_bfs = [add_build_file("ext-fw", prod_core, "libNetpaneCore.a"), add_build_file("ext-fw", ffi_lib_ref, "libnetpane_ffi.a")]
    ext_fw_bfs += [add_build_file("ext-fw", fw_refs[f], f) for f in ext_fws]

    mas_fw_bfs = [add_build_file("mas-fw", prod_core, "libNetpaneCore.a"), add_build_file("mas-fw", ffi_lib_ref, "libnetpane_ffi.a")]
    mas_fw_bfs += [add_build_file("mas-fw", fw_refs[f], f) for f in app_fws]

    dir_fw_bfs = [add_build_file("dir-fw", prod_core, "libNetpaneCore.a"), add_build_file("dir-fw", ffi_lib_ref, "libnetpane_ffi.a")]
    dir_fw_bfs += [add_build_file("dir-fw", fw_refs[f], f) for f in app_fws]

    embed_appex_bf = add_build_file(
        "mas-embed",
        prod_ext,
        "NetpaneProxyExtension.appex",
        "{ATTRIBUTES = (RemoveHeadersOnCopy, CodeSignOnCopy, ); }",
    )

    # Groups
    grp_root = pbx_id("group:root")
    grp_core = pbx_id("group:core")
    grp_ext = pbx_id("group:ext")
    grp_app = pbx_id("group:app")
    grp_res = pbx_id("group:res")
    grp_meta = pbx_id("group:meta")
    grp_fw = pbx_id("group:frameworks")
    grp_products = pbx_id("group:products")

    # Targets
    tgt_core = pbx_id("target:NetpaneCore")
    tgt_ext = pbx_id("target:NetpaneProxyExtension")
    tgt_mas = pbx_id("target:NetpaneMAS")
    tgt_direct = pbx_id("target:NetpaneDirect")
    proj_id = pbx_id("project:Netpane")

    def proxy_and_dep(owner: str, dep_target: str, dep_name: str, prod_ref: str, prod_name: str) -> tuple[str, str, str, str]:
        proxy_id = pbx_id(f"proxy:{owner}:{dep_name}")
        dep_id = pbx_id(f"dep:{owner}:{dep_name}")
        proxy_txt = (
            f"\t\t{proxy_id} /* PBXContainerItemProxy */ = {{\n"
            "\t\t\tisa = PBXContainerItemProxy;\n"
            f"\t\t\tcontainerPortal = {proj_id} /* Project object */;\n"
            "\t\t\tproxyType = 1;\n"
            f"\t\t\tremoteGlobalIDString = {dep_target};\n"
            f"\t\t\tremoteInfo = {dep_name};\n"
            "\t\t};"
        )
        dep_txt = (
            f"\t\t{dep_id} /* PBXTargetDependency */ = {{\n"
            "\t\t\tisa = PBXTargetDependency;\n"
            f"\t\t\ttarget = {dep_target} /* {dep_name} */;\n"
            f"\t\t\ttargetProxy = {proxy_id} /* PBXContainerItemProxy */;\n"
            "\t\t};"
        )
        return proxy_id, dep_id, proxy_txt, dep_txt

    proxies = []
    deps = []
    _, dep_ext_core, p_txt, d_txt = proxy_and_dep("ext", tgt_core, "NetpaneCore", prod_core, "libNetpaneCore.a")
    proxies.append(p_txt); deps.append(d_txt)
    _, dep_mas_core, p_txt, d_txt = proxy_and_dep("mas", tgt_core, "NetpaneCore", prod_core, "libNetpaneCore.a")
    proxies.append(p_txt); deps.append(d_txt)
    _, dep_mas_ext, p_txt, d_txt = proxy_and_dep("mas", tgt_ext, "NetpaneProxyExtension", prod_ext, "NetpaneProxyExtension.appex")
    proxies.append(p_txt); deps.append(d_txt)
    _, dep_dir_core, p_txt, d_txt = proxy_and_dep("dir", tgt_core, "NetpaneCore", prod_core, "libNetpaneCore.a")
    proxies.append(p_txt); deps.append(d_txt)

    # Phases
    def make_sources_phase(name: str, bfs: list[str]) -> tuple[str, str]:
        pid = pbx_id(f"phase:sources:{name}")
        items = "\n".join(f"\t\t\t\t{bf}," for bf in bfs)
        return pid, (
            f"\t\t{pid} /* Sources */ = {{\n"
            "\t\t\tisa = PBXSourcesBuildPhase;\n"
            "\t\t\tbuildActionMask = 2147483647;\n"
            "\t\t\tfiles = (\n"
            f"{items}\n"
            "\t\t\t);\n"
            "\t\t\trunOnlyForDeploymentPostprocessing = 0;\n"
            "\t\t};"
        )

    def make_resources_phase(name: str, bfs: list[str]) -> tuple[str, str]:
        pid = pbx_id(f"phase:resources:{name}")
        items = "\n".join(f"\t\t\t\t{bf}," for bf in bfs)
        return pid, (
            f"\t\t{pid} /* Resources */ = {{\n"
            "\t\t\tisa = PBXResourcesBuildPhase;\n"
            "\t\t\tbuildActionMask = 2147483647;\n"
            "\t\t\tfiles = (\n"
            f"{items}\n"
            "\t\t\t);\n"
            "\t\t\trunOnlyForDeploymentPostprocessing = 0;\n"
            "\t\t};"
        )

    def make_frameworks_phase(name: str, bfs: list[str]) -> tuple[str, str]:
        pid = pbx_id(f"phase:frameworks:{name}")
        items = "\n".join(f"\t\t\t\t{bf}," for bf in bfs)
        return pid, (
            f"\t\t{pid} /* Frameworks */ = {{\n"
            "\t\t\tisa = PBXFrameworksBuildPhase;\n"
            "\t\t\tbuildActionMask = 2147483647;\n"
            "\t\t\tfiles = (\n"
            f"{items}\n"
            "\t\t\t);\n"
            "\t\t\trunOnlyForDeploymentPostprocessing = 0;\n"
            "\t\t};"
        )

    core_src_pid, core_src_txt = make_sources_phase("NetpaneCore", core_src_bfs)
    core_fw_pid, core_fw_txt = make_frameworks_phase("NetpaneCore", [])
    ext_src_pid, ext_src_txt = make_sources_phase("NetpaneProxyExtension", ext_src_bfs)
    ext_res_pid, ext_res_txt = make_resources_phase("NetpaneProxyExtension", ext_res_bfs)
    ext_fw_pid, ext_fw_txt = make_frameworks_phase("NetpaneProxyExtension", ext_fw_bfs)
    mas_src_pid, mas_src_txt = make_sources_phase("NetpaneMAS", mas_src_bfs)
    mas_res_pid, mas_res_txt = make_resources_phase("NetpaneMAS", mas_res_bfs)
    mas_fw_pid, mas_fw_txt = make_frameworks_phase("NetpaneMAS", mas_fw_bfs)
    dir_src_pid, dir_src_txt = make_sources_phase("NetpaneDirect", dir_src_bfs)
    dir_res_pid, dir_res_txt = make_resources_phase("NetpaneDirect", dir_res_bfs)
    dir_fw_pid, dir_fw_txt = make_frameworks_phase("NetpaneDirect", dir_fw_bfs)

    embed_pid = pbx_id("phase:embed:NetpaneMAS")
    embed_txt = (
        f"\t\t{embed_pid} /* Embed Foundation Extensions */ = {{\n"
        "\t\t\tisa = PBXCopyFilesBuildPhase;\n"
        "\t\t\tbuildActionMask = 2147483647;\n"
        '\t\t\tdstPath = "";\n'
        "\t\t\tdstSubfolderSpec = 13;\n"
        "\t\t\tfiles = (\n"
        f"\t\t\t\t{embed_appex_bf} /* NetpaneProxyExtension.appex in Embed Foundation Extensions */,\n"
        "\t\t\t);\n"
        '\t\t\tname = "Embed Foundation Extensions";\n'
        "\t\t\trunOnlyForDeploymentPostprocessing = 0;\n"
        "\t\t};"
    )

    def format_settings(settings: dict[str, str | list[str]]) -> str:
        lines = []
        for k in sorted(settings):
            v = settings[k]
            if isinstance(v, list):
                arr = "\n".join(f"\t\t\t\t\t{q(item)}," for item in v)
                lines.append(f"\t\t\t\t{k} = (\n{arr}\n\t\t\t\t);")
            else:
                lines.append(f"\t\t\t\t{k} = {q(v)};")
        return "\n".join(lines)

    def make_config_list(owner: str, debug: dict[str, str | list[str]], release: dict[str, str | list[str]]) -> tuple[str, str, str]:
        dbg_id = pbx_id(f"cfg:{owner}:Debug")
        rel_id = pbx_id(f"cfg:{owner}:Release")
        list_id = pbx_id(f"cfglist:{owner}")
        cfgs = (
            f"\t\t{dbg_id} /* Debug */ = {{\n"
            "\t\t\tisa = XCBuildConfiguration;\n"
            "\t\t\tbuildSettings = {\n"
            f"{format_settings(debug)}\n"
            "\t\t\t};\n"
            "\t\t\tname = Debug;\n"
            "\t\t};\n"
            f"\t\t{rel_id} /* Release */ = {{\n"
            "\t\t\tisa = XCBuildConfiguration;\n"
            "\t\t\tbuildSettings = {\n"
            f"{format_settings(release)}\n"
            "\t\t\t};\n"
            "\t\t\tname = Release;\n"
            "\t\t};"
        )
        clist = (
            f"\t\t{list_id} /* Build configuration list for {owner} */ = {{\n"
            "\t\t\tisa = XCConfigurationList;\n"
            "\t\t\tbuildConfigurations = (\n"
            f"\t\t\t\t{dbg_id} /* Debug */,\n"
            f"\t\t\t\t{rel_id} /* Release */,\n"
            "\t\t\t);\n"
            "\t\t\tdefaultConfigurationIsVisible = 0;\n"
            "\t\t\tdefaultConfigurationName = Release;\n"
            "\t\t};"
        )
        return list_id, cfgs, clist

    proj_common = {
        "ALWAYS_SEARCH_USER_PATHS": "NO",
        "CLANG_ENABLE_MODULES": "YES",
        "CLANG_ENABLE_OBJC_ARC": "YES",
        "CURRENT_PROJECT_VERSION": BUILD_NUMBER,
        "DEVELOPMENT_TEAM": team_id,
        "MACOSX_DEPLOYMENT_TARGET": "15.0",
        "MARKETING_VERSION": MARKETING_VERSION,
        "OTHER_LDFLAGS": ["$(inherited)", "-lbsm"],
        "SDKROOT": "macosx",
        "SWIFT_STRICT_CONCURRENCY": "complete",
        "SWIFT_VERSION": "6.0",
    }
    proj_dbg = {**proj_common, "DEBUG_INFORMATION_FORMAT": "dwarf", "ENABLE_TESTABILITY": "YES", "ONLY_ACTIVE_ARCH": "YES", "SWIFT_OPTIMIZATION_LEVEL": "-Onone"}
    proj_rel = {**proj_common, "DEBUG_INFORMATION_FORMAT": "dwarf-with-dsym", "ENABLE_NS_ASSERTIONS": "NO", "SWIFT_COMPILATION_MODE": "wholemodule", "SWIFT_OPTIMIZATION_LEVEL": "-O"}

    core_settings = {
        "APPLICATION_EXTENSION_API_ONLY": "YES",
        "CODE_SIGNING_ALLOWED": "NO",
        "HEADER_SEARCH_PATHS": ["$(inherited)", "$(SRCROOT)/../crates/netpane-ffi/include"],
        "PRODUCT_NAME": "$(TARGET_NAME)",
        "SKIP_INSTALL": "YES",
        "SWIFT_INCLUDE_PATHS": ["$(inherited)", "$(SRCROOT)/NetpaneApp/Sources/CNetpaneFFI"],
    }

    ext_settings = {
        "APPLICATION_EXTENSION_API_ONLY": "YES",
        "CODE_SIGN_ENTITLEMENTS": "NetpaneApp/Entitlements/NetpaneProxyExtension.entitlements",
        "CODE_SIGN_STYLE": "Automatic",
        "COPY_PHASE_STRIP": "NO",
        "ENABLE_APP_SANDBOX": "YES",
        "HEADER_SEARCH_PATHS": ["$(inherited)", "$(SRCROOT)/../crates/netpane-ffi/include"],
        "INFOPLIST_FILE": "NetpaneApp/Sources/NetpaneProxyExtension/Info.plist",
        "LD_RUNPATH_SEARCH_PATHS": ["$(inherited)", "@executable_path/../Frameworks", "@executable_path/../../../../Frameworks"],
        "LIBRARY_SEARCH_PATHS": ["$(inherited)", "$(SRCROOT)/../target/release"],
        "PRODUCT_BUNDLE_IDENTIFIER": "dev.hino.netpane.proxy-extension",
        "PRODUCT_NAME": "NetpaneProxyExtension",
        "SKIP_INSTALL": "YES",
        "SWIFT_INCLUDE_PATHS": ["$(inherited)", "$(SRCROOT)/NetpaneApp/Sources/CNetpaneFFI"],
        "WRAPPER_EXTENSION": "appex",
    }

    mas_settings = {
        "CODE_SIGN_ENTITLEMENTS": "NetpaneApp/Entitlements/NetpaneMAS.entitlements",
        "CODE_SIGN_STYLE": "Automatic",
        "COMBINE_HIDPI_IMAGES": "YES",
        "ENABLE_APP_SANDBOX": "YES",
        "HEADER_SEARCH_PATHS": ["$(inherited)", "$(SRCROOT)/../crates/netpane-ffi/include"],
        "INFOPLIST_FILE": "NetpaneApp/Info-MAS.plist",
        "INSTALL_PATH": "$(LOCAL_APPS_DIR)",
        "LD_RUNPATH_SEARCH_PATHS": ["$(inherited)", "@executable_path/../Frameworks"],
        "LIBRARY_SEARCH_PATHS": ["$(inherited)", "$(SRCROOT)/../target/release"],
        "PRODUCT_BUNDLE_IDENTIFIER": "dev.hino.netpane",
        "PRODUCT_NAME": "Netpane",
        "SKIP_INSTALL": "NO",
        "SWIFT_ACTIVE_COMPILATION_CONDITIONS": "NETPANE_MAS",
        "SWIFT_INCLUDE_PATHS": ["$(inherited)", "$(SRCROOT)/NetpaneApp/Sources/CNetpaneFFI"],
    }

    direct_settings = {
        "CODE_SIGN_ENTITLEMENTS": "NetpaneApp/Entitlements/NetpaneDirect.entitlements",
        "CODE_SIGN_STYLE": "Automatic",
        "COMBINE_HIDPI_IMAGES": "YES",
        "ENABLE_APP_SANDBOX": "NO",
        "ENABLE_HARDENED_RUNTIME": "YES",
        "HEADER_SEARCH_PATHS": ["$(inherited)", "$(SRCROOT)/../crates/netpane-ffi/include"],
        "INFOPLIST_FILE": "NetpaneApp/Info-Direct.plist",
        "INSTALL_PATH": "$(LOCAL_APPS_DIR)",
        "LD_RUNPATH_SEARCH_PATHS": ["$(inherited)", "@executable_path/../Frameworks"],
        "LIBRARY_SEARCH_PATHS": ["$(inherited)", "$(SRCROOT)/../target/release"],
        "PRODUCT_BUNDLE_IDENTIFIER": "dev.hino.netpane.direct",
        "PRODUCT_NAME": "Netpane",
        "SKIP_INSTALL": "NO",
        "SWIFT_ACTIVE_COMPILATION_CONDITIONS": "NETPANE_DIRECT",
        "SWIFT_INCLUDE_PATHS": ["$(inherited)", "$(SRCROOT)/NetpaneApp/Sources/CNetpaneFFI"],
    }

    proj_cfg_list, proj_cfgs, proj_cl_txt = make_config_list("Project", proj_dbg, proj_rel)
    core_cfg_list, core_cfgs, core_cl_txt = make_config_list("NetpaneCore", core_settings, core_settings)
    ext_cfg_list, ext_cfgs, ext_cl_txt = make_config_list("NetpaneProxyExtension", ext_settings, ext_settings)
    mas_cfg_list, mas_cfgs, mas_cl_txt = make_config_list("NetpaneMAS", mas_settings, mas_settings)
    dir_cfg_list, dir_cfgs, dir_cl_txt = make_config_list("NetpaneDirect", direct_settings, direct_settings)

    build_file_lines = []
    for bf_id, ref_id, name, settings in build_files:
        set_part = f" settings = {settings};" if settings else ""
        build_file_lines.append(
            f"\t\t{bf_id} /* {name} */ = {{isa = PBXBuildFile; fileRef = {ref_id} /* {name} */;{set_part} }};"
        )

    def group_children(ids: list[str]) -> str:
        return "\n".join(f"\t\t\t\t{i}," for i in ids)

    return "\n".join([
        "// !$*UTF8*$!",
        "{",
        "\tarchiveVersion = 1;",
        "\tclasses = {",
        "\t};",
        "\tobjectVersion = 56;",
        "\tobjects = {",
        "",
        "/* Begin PBXBuildFile section */",
        *build_file_lines,
        "/* End PBXBuildFile section */",
        "",
        "/* Begin PBXContainerItemProxy section */",
        *proxies,
        "/* End PBXContainerItemProxy section */",
        "",
        "/* Begin PBXCopyFilesBuildPhase section */",
        embed_txt,
        "/* End PBXCopyFilesBuildPhase section */",
        "",
        "/* Begin PBXFileReference section */",
        *[file_refs[k] for k in sorted(file_refs)],
        "/* End PBXFileReference section */",
        "",
        "/* Begin PBXFrameworksBuildPhase section */",
        core_fw_txt,
        ext_fw_txt,
        mas_fw_txt,
        dir_fw_txt,
        "/* End PBXFrameworksBuildPhase section */",
        "",
        "/* Begin PBXGroup section */",
        f"\t\t{grp_root} = {{",
        "\t\t\tisa = PBXGroup;",
        "\t\t\tchildren = (",
        group_children([grp_core, grp_ext, grp_app, grp_res, grp_meta, grp_fw, grp_products]),
        "\t\t\t);",
        '\t\t\tsourceTree = "<group>";',
        "\t\t};",
        f"\t\t{grp_core} /* NetpaneCore */ = {{",
        "\t\t\tisa = PBXGroup;",
        "\t\t\tchildren = (",
        group_children([rid for _, rid in core_refs]),
        "\t\t\t);",
        "\t\t\tname = NetpaneCore;",
        '\t\t\tsourceTree = "<group>";',
        "\t\t};",
        f"\t\t{grp_ext} /* NetpaneProxyExtension */ = {{",
        "\t\t\tisa = PBXGroup;",
        "\t\t\tchildren = (",
        group_children([rid for _, rid in ext_refs]),
        "\t\t\t);",
        "\t\t\tname = NetpaneProxyExtension;",
        '\t\t\tsourceTree = "<group>";',
        "\t\t};",
        f"\t\t{grp_app} /* Netpane */ = {{",
        "\t\t\tisa = PBXGroup;",
        "\t\t\tchildren = (",
        group_children([rid for _, rid in app_refs]),
        "\t\t\t);",
        "\t\t\tname = Netpane;",
        '\t\t\tsourceTree = "<group>";',
        "\t\t};",
        f"\t\t{grp_res} /* Resources */ = {{",
        "\t\t\tisa = PBXGroup;",
        "\t\t\tchildren = (",
        group_children([rid for _, rid in res_refs] + [app_priv_ref, ext_priv_ref]),
        "\t\t\t);",
        "\t\t\tname = Resources;",
        '\t\t\tsourceTree = "<group>";',
        "\t\t};",
        f"\t\t{grp_meta} /* Config */ = {{",
        "\t\t\tisa = PBXGroup;",
        "\t\t\tchildren = (",
        group_children(extra_ref_ids),
        "\t\t\t);",
        "\t\t\tname = Config;",
        '\t\t\tsourceTree = "<group>";',
        "\t\t};",
        f"\t\t{grp_fw} /* Frameworks */ = {{",
        "\t\t\tisa = PBXGroup;",
        "\t\t\tchildren = (",
        group_children([ffi_lib_ref] + [fw_refs[f] for f in frameworks]),
        "\t\t\t);",
        "\t\t\tname = Frameworks;",
        '\t\t\tsourceTree = "<group>";',
        "\t\t};",
        f"\t\t{grp_products} /* Products */ = {{",
        "\t\t\tisa = PBXGroup;",
        "\t\t\tchildren = (",
        group_children([prod_core, prod_ext, prod_mas, prod_direct]),
        "\t\t\t);",
        "\t\t\tname = Products;",
        '\t\t\tsourceTree = "<group>";',
        "\t\t};",
        "/* End PBXGroup section */",
        "",
        "/* Begin PBXNativeTarget section */",
        f"\t\t{tgt_core} /* NetpaneCore */ = {{",
        "\t\t\tisa = PBXNativeTarget;",
        f"\t\t\tbuildConfigurationList = {core_cfg_list};",
        "\t\t\tbuildPhases = (",
        f"\t\t\t\t{core_src_pid} /* Sources */,",
        f"\t\t\t\t{core_fw_pid} /* Frameworks */,",
        "\t\t\t);",
        "\t\t\tbuildRules = ();",
        "\t\t\tdependencies = ();",
        "\t\t\tname = NetpaneCore;",
        "\t\t\tproductName = NetpaneCore;",
        f"\t\t\tproductReference = {prod_core};",
        '\t\t\tproductType = "com.apple.product-type.library.static";',
        "\t\t};",
        f"\t\t{tgt_ext} /* NetpaneProxyExtension */ = {{",
        "\t\t\tisa = PBXNativeTarget;",
        f"\t\t\tbuildConfigurationList = {ext_cfg_list};",
        "\t\t\tbuildPhases = (",
        f"\t\t\t\t{ext_src_pid} /* Sources */,",
        f"\t\t\t\t{ext_fw_pid} /* Frameworks */,",
        f"\t\t\t\t{ext_res_pid} /* Resources */,",
        "\t\t\t);",
        "\t\t\tbuildRules = ();",
        "\t\t\tdependencies = (",
        f"\t\t\t\t{dep_ext_core},",
        "\t\t\t);",
        "\t\t\tname = NetpaneProxyExtension;",
        "\t\t\tproductName = NetpaneProxyExtension;",
        f"\t\t\tproductReference = {prod_ext};",
        '\t\t\tproductType = "com.apple.product-type.app-extension";',
        "\t\t};",
        f"\t\t{tgt_mas} /* NetpaneMAS */ = {{",
        "\t\t\tisa = PBXNativeTarget;",
        f"\t\t\tbuildConfigurationList = {mas_cfg_list};",
        "\t\t\tbuildPhases = (",
        f"\t\t\t\t{mas_src_pid} /* Sources */,",
        f"\t\t\t\t{mas_fw_pid} /* Frameworks */,",
        f"\t\t\t\t{mas_res_pid} /* Resources */,",
        f"\t\t\t\t{embed_pid} /* Embed Foundation Extensions */,",
        "\t\t\t);",
        "\t\t\tbuildRules = ();",
        "\t\t\tdependencies = (",
        f"\t\t\t\t{dep_mas_core},",
        f"\t\t\t\t{dep_mas_ext},",
        "\t\t\t);",
        "\t\t\tname = NetpaneMAS;",
        "\t\t\tproductName = Netpane;",
        f"\t\t\tproductReference = {prod_mas};",
        '\t\t\tproductType = "com.apple.product-type.application";',
        "\t\t};",
        f"\t\t{tgt_direct} /* NetpaneDirect */ = {{",
        "\t\t\tisa = PBXNativeTarget;",
        f"\t\t\tbuildConfigurationList = {dir_cfg_list};",
        "\t\t\tbuildPhases = (",
        f"\t\t\t\t{dir_src_pid} /* Sources */,",
        f"\t\t\t\t{dir_fw_pid} /* Frameworks */,",
        f"\t\t\t\t{dir_res_pid} /* Resources */,",
        "\t\t\t);",
        "\t\t\tbuildRules = ();",
        "\t\t\tdependencies = (",
        f"\t\t\t\t{dep_dir_core},",
        "\t\t\t);",
        "\t\t\tname = NetpaneDirect;",
        "\t\t\tproductName = Netpane;",
        f"\t\t\tproductReference = {prod_direct};",
        '\t\t\tproductType = "com.apple.product-type.application";',
        "\t\t};",
        "/* End PBXNativeTarget section */",
        "",
        "/* Begin PBXProject section */",
        f"\t\t{proj_id} /* Project object */ = {{",
        "\t\t\tisa = PBXProject;",
        "\t\t\tattributes = {",
        "\t\t\t\tLastSwiftUpdateCheck = 1600;",
        "\t\t\t\tLastUpgradeCheck = 1600;",
        "\t\t\t\tTargetAttributes = {",
        f"\t\t\t\t\t{tgt_ext} = {{ DevelopmentTeam = {q(team_id)}; SystemCapabilities = {{ com.apple.ApplicationGroups.Mac = {{ enabled = 1; }}; com.apple.NetworkExtensions = {{ enabled = 1; }}; com.apple.Sandbox = {{ enabled = 1; }}; }}; }};",
        f"\t\t\t\t\t{tgt_mas} = {{ DevelopmentTeam = {q(team_id)}; SystemCapabilities = {{ com.apple.ApplicationGroups.Mac = {{ enabled = 1; }}; com.apple.NetworkExtensions = {{ enabled = 1; }}; com.apple.Sandbox = {{ enabled = 1; }}; }}; }};",
        f"\t\t\t\t\t{tgt_direct} = {{ DevelopmentTeam = {q(team_id)}; }};",
        "\t\t\t\t};",
        "\t\t\t};",
        f"\t\t\tbuildConfigurationList = {proj_cfg_list};",
        '\t\t\tcompatibilityVersion = "Xcode 16.0";',
        "\t\t\tdevelopmentRegion = en;",
        "\t\t\thasScannedForEncodings = 0;",
        "\t\t\tknownRegions = (en, Base);",
        f"\t\t\tmainGroup = {grp_root};",
        f"\t\t\tproductRefGroup = {grp_products};",
        '\t\t\tprojectDirPath = "";',
        '\t\t\tprojectRoot = "";',
        "\t\t\ttargets = (",
        f"\t\t\t\t{tgt_core} /* NetpaneCore */,",
        f"\t\t\t\t{tgt_ext} /* NetpaneProxyExtension */,",
        f"\t\t\t\t{tgt_mas} /* NetpaneMAS */,",
        f"\t\t\t\t{tgt_direct} /* NetpaneDirect */,",
        "\t\t\t);",
        "\t\t};",
        "/* End PBXProject section */",
        "",
        "/* Begin PBXResourcesBuildPhase section */",
        ext_res_txt,
        mas_res_txt,
        dir_res_txt,
        "/* End PBXResourcesBuildPhase section */",
        "",
        "/* Begin PBXSourcesBuildPhase section */",
        core_src_txt,
        ext_src_txt,
        mas_src_txt,
        dir_src_txt,
        "/* End PBXSourcesBuildPhase section */",
        "",
        "/* Begin PBXTargetDependency section */",
        *deps,
        "/* End PBXTargetDependency section */",
        "",
        "/* Begin XCBuildConfiguration section */",
        proj_cfgs,
        core_cfgs,
        ext_cfgs,
        mas_cfgs,
        dir_cfgs,
        "/* End XCBuildConfiguration section */",
        "",
        "/* Begin XCConfigurationList section */",
        proj_cl_txt,
        core_cl_txt,
        ext_cl_txt,
        mas_cl_txt,
        dir_cl_txt,
        "/* End XCConfigurationList section */",
        "\t};",
        f"\trootObject = {proj_id} /* Project object */;",
        "}",
        "",
    ])


def generate_scheme(target_name: str, blueprint_id: str, buildable_name: str) -> str:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<Scheme
   LastUpgradeVersion = "1600"
   version = "1.7">
   <BuildAction
      parallelizeBuildables = "YES"
      buildImplicitDependencies = "YES">
      <BuildActionEntries>
         <BuildActionEntry
            buildForTesting = "YES"
            buildForRunning = "YES"
            buildForProfiling = "YES"
            buildForArchiving = "YES"
            buildForAnalyzing = "YES">
            <BuildableReference
               BuildableIdentifier = "primary"
               BlueprintIdentifier = "{blueprint_id}"
               BuildableName = "{buildable_name}"
               BlueprintName = "{target_name}"
               ReferencedContainer = "container:Netpane.xcodeproj">
            </BuildableReference>
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>
   <LaunchAction
      buildConfiguration = "Debug"
      selectedDebuggerIdentifier = "Xcode.DebuggerFoundation.Debugger.LLDB"
      selectedLauncherIdentifier = "Xcode.DebuggerFoundation.Launcher.LLDB"
      launchStyle = "0"
      useCustomWorkingDirectory = "NO"
      ignoresPersistentStateOnLaunch = "NO"
      debugDocumentVersioning = "YES"
      allowLocationSimulation = "YES">
      <BuildableProductRunnable
         runnableDebuggingMode = "0">
         <BuildableReference
            BuildableIdentifier = "primary"
            BlueprintIdentifier = "{blueprint_id}"
            BuildableName = "{buildable_name}"
            BlueprintName = "{target_name}"
            ReferencedContainer = "container:Netpane.xcodeproj">
         </BuildableReference>
      </BuildableProductRunnable>
   </LaunchAction>
   <ArchiveAction
      buildConfiguration = "Release"
      revealArchiveInOrganizer = "YES">
   </ArchiveAction>
</Scheme>
"""


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="Fail if checked-in Netpane.xcodeproj differs")
    args = parser.parse_args()

    expected_files = {
        XCODEPROJ_DIR / "project.pbxproj": generate_pbxproj("" if args.check else None),
        SCHEMES_DIR / "NetpaneMAS.xcscheme": generate_scheme("NetpaneMAS", pbx_id("target:NetpaneMAS"), "Netpane.app"),
        SCHEMES_DIR / "NetpaneDirect.xcscheme": generate_scheme("NetpaneDirect", pbx_id("target:NetpaneDirect"), "Netpane.app"),
    }

    if args.check:
        mismatches = []
        for path, content in expected_files.items():
            if not path.exists() or path.read_text(encoding="utf-8") != content:
                mismatches.append(path.relative_to(MACOS_DIR.parent).as_posix())
        if mismatches:
            print("Netpane.xcodeproj is out of date:", ", ".join(mismatches), file=sys.stderr)
            print("Run: python3 macos/NetpaneApp/scripts/generate_xcodeproj.py", file=sys.stderr)
            return 1
        print("Netpane.xcodeproj matches generate_xcodeproj.py output.")
        return 0

    for path, content in expected_files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    print(f"Generated {XCODEPROJ_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
