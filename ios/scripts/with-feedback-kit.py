#!/usr/bin/env python3
"""Write a copy of vault.xcodeproj that also links FeedbackKit from a local package.

FeedbackKit is private and this repository is public, so the committed project never
references it: CI and contributors build without it, and the app hides its feedback form
(`#if canImport(FeedbackKit)`). Release builds run this to produce VaultRelease.xcodeproj
(git-ignored) next to the real project, so the app's synchronized source folder and the
../swift package resolve exactly as they do in the committed project.

usage: with-feedback-kit.py <ios dir> <feedback-kit path relative to the ios dir>
"""
import pathlib
import shutil
import sys

ios = pathlib.Path(sys.argv[1]).resolve()
package_path = sys.argv[2]
source = ios / "vault.xcodeproj"
target = ios / "VaultRelease.xcodeproj"

# Object ids of the committed project this patch anchors on.
APP_TARGET_PRODUCTS = "\t\t\t\tE1A000000000000000000006 /* VaultPlatformDarwin */,\n"
APP_FRAMEWORKS = "\t\t\t\tE1A000000000000000000005 /* VaultPlatformDarwin in Frameworks */,\n"
PACKAGE_REFERENCES = '\t\t\t\tE1A00000000000000000001B /* XCLocalSwiftPackageReference "../swift" */,\n'
BUILD_FILE_END = "/* End PBXBuildFile section */"
LOCAL_PACKAGES_END = "/* End XCLocalSwiftPackageReference section */"
PRODUCTS_END = "/* End XCSwiftPackageProductDependency section */"

BUILD_FILE = "E1AF00000000000000000001"
PRODUCT = "E1AF00000000000000000002"
PACKAGE = "E1AF00000000000000000003"


def insert_before(text: str, anchor: str, addition: str) -> str:
    if text.count(anchor) != 1:
        sys.exit(f"with-feedback-kit: anchor not found exactly once: {anchor.strip()}")
    return text.replace(anchor, addition + anchor)


def insert_after(text: str, anchor: str, addition: str) -> str:
    if text.count(anchor) != 1:
        sys.exit(f"with-feedback-kit: anchor not found exactly once: {anchor.strip()}")
    return text.replace(anchor, anchor + addition)


pbx = (source / "project.pbxproj").read_text()
pbx = insert_before(
    pbx, BUILD_FILE_END,
    f"\t\t{BUILD_FILE} /* FeedbackKit in Frameworks */ = {{isa = PBXBuildFile; productRef = {PRODUCT} /* FeedbackKit */; }};\n")
pbx = insert_after(pbx, APP_FRAMEWORKS, f"\t\t\t\t{BUILD_FILE} /* FeedbackKit in Frameworks */,\n")
pbx = insert_after(pbx, APP_TARGET_PRODUCTS, f"\t\t\t\t{PRODUCT} /* FeedbackKit */,\n")
pbx = insert_after(pbx, PACKAGE_REFERENCES, f'\t\t\t\t{PACKAGE} /* XCLocalSwiftPackageReference "FeedbackKit" */,\n')
pbx = insert_before(
    pbx, LOCAL_PACKAGES_END,
    f'\t\t{PACKAGE} /* XCLocalSwiftPackageReference "FeedbackKit" */ = {{\n'
    f"\t\t\tisa = XCLocalSwiftPackageReference;\n"
    f"\t\t\trelativePath = {package_path};\n"
    f"\t\t}};\n")
pbx = insert_before(
    pbx, PRODUCTS_END,
    f"\t\t{PRODUCT} /* FeedbackKit */ = {{\n"
    f"\t\t\tisa = XCSwiftPackageProductDependency;\n"
    f'\t\t\tpackage = {PACKAGE} /* XCLocalSwiftPackageReference "FeedbackKit" */;\n'
    f"\t\t\tproductName = FeedbackKit;\n"
    f"\t\t}};\n")

if target.exists():
    shutil.rmtree(target)
(target / "xcshareddata" / "xcschemes").mkdir(parents=True)
(target / "project.pbxproj").write_text(pbx)
scheme = (source / "xcshareddata" / "xcschemes" / "vault.xcscheme").read_text()
(target / "xcshareddata" / "xcschemes" / "vault.xcscheme").write_text(
    scheme.replace("container:vault.xcodeproj", "container:VaultRelease.xcodeproj"))
print(target)
