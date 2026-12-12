import contextlib
import importlib
import io
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from caa_rr_check.cli import check_text, main
from caa_rr_check.hygiene import project_tree_problem

class CheckerTests(unittest.TestCase):
    def run_records(self, text, name='certs.example.com'):
        lines, status = check_text(text.encode(), name)
        return '\n'.join(lines), status

    def assert_record(self, text, expected, status=0, name='certs.example.com'):
        out, actual = self.run_records(text, name)
        self.assertEqual(actual, status, out)
        self.assertIn(expected, out)
        return out

    def test_rfc_two_issuers(self):
        self.assert_record('CAA 0 issue "ca1.example.net"\nCAA 0 issue "ca2.example.org"', 'VERDICT issuers ca1.example.net ca2.example.org')
    def test_empty_issuer_semicolon(self):
        out = self.assert_record('CAA 0 issue ";"', 'issuer -')
        self.assertIn('VERDICT no-issuer', out)
    def test_empty_quoted_value(self):
        self.assert_record('CAA 0 issue ""', 'VERDICT no-issuer')
    def test_whitespace_only_value(self):
        self.assert_record('CAA 0 issue "   "', 'issuer -')
    def test_malformed_percent(self):
        out = self.assert_record('CAA 0 issue "%%%%%"', 'VERDICT no-issuer', 1)
        self.assertIn('bad-issue', out)
    def test_parameter_value_hidden(self):
        out = self.assert_record('CAA 0 issue "ca.example; account=230123"', 'tag account len 6')
        self.assertNotIn('230123', out)
    def test_two_parameters(self):
        out = self.assert_record('CAA 0 issue "ca.example; a=foo; B=bar"', 'params 2')
        self.assertIn('tag a len 3', out); self.assertIn('tag B len 3', out)
        self.assert_record('CAA 0 issue "ca.example\t;\taccount\t=\tvalue"', 'tag account len 5')
    def test_invalid_parameter_tags(self):
        for prop, name in (('issue', 'example.com'), ('issuewild', '*.example.com')):
            for tag in ('-', '--', 'account-', '-account'):
                out = self.assert_record('CAA 0 ' + prop + ' "ca.example; ' + tag + '=x"', 'bad-issue', 1, name)
                self.assertIn('VERDICT no-issuer', out)
            for value in ('ca.example;=x', 'ca.example; =x', 'ca.example; account=two words'):
                out = self.assert_record('CAA 0 ' + prop + ' "' + value + '"', 'bad-issue', 1, name)
                self.assertIn('VERDICT no-issuer', out)
            out = self.assert_record('CAA 0 ' + prop + ' "ca.example; account=230123 "', 'tag account len 6', name=name)
            self.assertIn('VERDICT issuers ca.example', out)
            self.assertNotIn('230123', out)
            for tag in ('account-id', 'a--b'):
                out = self.assert_record('CAA 0 ' + prop + ' "ca.example; ' + tag + '=x"', 'tag ' + tag + ' len 1', name=name)
                self.assertIn('VERDICT issuers ca.example', out)
    def test_named_issuer_with_empty_parameter_list(self):
        for prop, name in (('issue', 'example.com'), ('issuewild', '*.example.com')):
            out = self.assert_record('CAA 0 ' + prop + ' "ca.example; "', 'issuer ca.example params 0', name=name)
            self.assertIn('VERDICT issuers ca.example', out)
    def test_additive_empty_and_named(self):
        self.assert_record('CAA 0 issue ";"\nCAA 0 issue "ca.example"', 'VERDICT issuers ca.example')
    def test_flags_128_critical(self):
        out = self.assert_record('CAA 128 issue "ca.example"', 'INFO critical')
        self.assertNotIn('reserved-flag', out)
        self.assertIn('VERDICT issuers ca.example', out)
    def test_flags_1_reserved(self):
        out = self.assert_record('CAA 1 issue "ca.example"', 'WARNING reserved-flag')
        self.assertNotIn('INFO critical', out)
        self.assertIn('VERDICT issuers ca.example', out)
    def test_flags_129_both(self):
        out = self.assert_record('CAA 129 issue "ca.example"', 'INFO critical')
        self.assertLess(out.index('reserved-flag'), out.index('INFO critical'))
    def test_flags_010_is_decimal(self):
        out = self.assert_record('CAA 010 issue "ca.example"', 'reserved-flag')
        self.assertNotIn('critical', out)
    def test_bad_flags(self):
        for flags in ('', '256', '0100', '+1', '-1', '0x1'):
            self.assert_record('CAA ' + flags, 'bad-flags', 1)
    def test_bad_tag_hyphen(self):
        self.assert_record('CAA 0 issue-wild "ca.example"', 'bad-tag', 1)
    def test_tag_case(self):
        self.assert_record('CAA 0 Issue "ca.example"', 'VERDICT issuers ca.example')
        self.assert_record('CAA 0 Issue "ca.example"', 'tag-case')
    def test_critical_unknown_blocks(self):
        out = self.assert_record('CAA 0 issue "ca.example"\nCAA 128 tbs "Unknown"', 'VERDICT blocked-critical-unknown')
        self.assertIn('unknown-tag', out); self.assertIn('critical-unknown', out)
    def test_unknown_noncritical(self):
        self.assert_record('CAA 0 contactphone "x"\nCAA 0 issue "ca.example"', 'VERDICT issuers ca.example')
    def test_normal_name_ignores_issuewild(self):
        out = self.assert_record('CAA 0 issue "a.example"\nCAA 0 issuewild "b.example"', 'VERDICT issuers a.example')
        self.assertIn('ignored-issuewild', out)
    def test_wildcard_ignores_issue(self):
        out = self.assert_record('CAA 0 issue "a.example"\nCAA 0 issuewild "b.example"', 'VERDICT issuers b.example', name='*.example.com')
        self.assertIn('ignored-issue:', out)
    def test_wildcard_without_issuewild_uses_issue(self):
        self.assert_record('CAA 0 issue "a.example"', 'VERDICT issuers a.example', name='*.example.com')
    def test_issue_semicolon_denies_apex(self):
        self.assert_record('CAA 0 issuewild "b.example"\nCAA 0 issue ";"', 'VERDICT no-issuer')
    def test_issuewild_only_non_wildcard(self):
        self.assert_record('CAA 0 issuewild "b.example"', 'VERDICT no-issue-property')
    def test_bad_issuewild_counts(self):
        out = self.assert_record('CAA 0 issue "a.example"\nCAA 0 issuewild "%%%%%"', 'VERDICT no-issuer', 1, '*.example.com')
        self.assertIn('ignored-issue:', out)
    def test_no_name_skips_verdict(self):
        out, status = self.run_records('CAA 0 issue "ca.example"', None)
        self.assertEqual(status, 0); self.assertNotIn('VERDICT', out)
    def test_iodef_alone_no_issue_property(self):
        self.assert_record('CAA 0 iodef "https://iodef.example/path"', 'VERDICT no-issue-property')
    def test_bad_names_exit_2(self):
        for name in ('*', '*.*.example.com', 'example.com.', '-bad.example'):
            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(['--name', name, 'samples/clean-caa.txt']), 2)
                self.assertNotIn('VERDICT', out.getvalue())
    def test_mailto_hides_address(self):
        address = 'local' + '@' + 'example.com'
        out = self.assert_record('CAA 0 iodef "mailto:' + address + '"', 'scheme mailto')
        self.assertNotIn(address, out)
    def test_https_host(self):
        self.assert_record('CAA 0 iodef "https://iodef.example/path"', 'scheme https host iodef.example')
    def test_ftp_scheme(self):
        self.assert_record('CAA 0 iodef "ftp://example.com"', 'iodef-scheme', 1)
    def test_mailto_empty(self):
        self.assert_record('CAA 0 iodef "mailto:"', 'bad-iodef', 1)
    def test_ipv4_and_ipv6(self):
        self.assert_record('CAA 0 iodef "http://192.0.2.10:8080/a"', 'host 192.0.2.10')
        self.assert_record('CAA 0 iodef "https://[2001:db8::1]:443/a"', 'host [2001:db8::1]')
    def test_numeric_ldh_host(self):
        self.assert_record('CAA 0 iodef "https://999.999/path"', 'host 999.999')
    def test_userinfo_rejected(self):
        self.assert_record('CAA 0 iodef "https://user' + '@' + 'example.com/"', 'bad-iodef', 1)
        for scheme in ('http', 'https'):
            self.assert_record('CAA 0 iodef "' + scheme + '://example.com/path' + '@' + 'value"', 'bad-iodef', 1)
    def test_unquoted_semicolon_comment(self):
        out = self.assert_record('CAA 0 issue ca.example;account=1', 'length 9')
        self.assertIn('params 0', out)
    def test_quoted_parameter(self):
        self.assert_record('CAA 0 issue "ca.example;account=1"', 'params 1')
    def test_decimal_046_is_dot(self):
        self.assert_record(r'CAA 0 issue "ca\046example"', 'issuer ca.example')
    def test_decimal_038_bad_issue(self):
        self.assert_record(r'CAA 0 issue "ca\038example"', 'bad-issue', 1)
    def test_bad_escape(self):
        for escape in (r'\256', r'\41'):
            self.assert_record('CAA 0 issue "' + escape + '"', 'bad-escape', 1)
    def test_bad_value_and_line_limits(self):
        for line in ('CAA 0 issue', 'CAA 0 issue "unclosed', 'CAA 0 issue two words'):
            self.assert_record(line, 'bad-value', 1)
        for line in ('CAA 0 issue "' + 'a' * 4090 + '"',
                     'CAA 0 issue "' + 'a' * 2049 + '"'):
            self.assert_record(line, 'too-long', 1)
    def test_control_field_separators(self):
        for separator in ('\v', '\f', '\x1c', '\x1d', '\x1e', '\x1f'):
            for line in ('CAA 0' + separator + 'issue "ca.example"',
                         'CAA 0 issue' + separator + '"ca.example"'):
                out, status = self.run_records(line)
                self.assertEqual(status, 1, out)
                self.assertNotIn('VERDICT issuers', out)
    def test_not_caa(self):
        for line in ('owner CAA 0 issue x', '$ORIGIN x', '# comment', r'OTHER \256'):
            self.assert_record(line, 'bad-line', 1)
    def test_blank_and_comment_lines(self):
        out = self.assert_record('\n ; comment\nCAA 0 issue "ca.example"', 'L3 INFO issue')
        self.assertNotIn('L1', out); self.assertNotIn('L2', out)
    def test_duplicate_issuer_once(self):
        self.assert_record('CAA 0 issue "ca.example"\nCAA 0 issue "CA.example"', 'VERDICT issuers ca.example')
        out, _ = self.run_records('CAA 0 issue "ca.example"\nCAA 0 issue "CA.example"')
        self.assertEqual(out.splitlines()[-1], 'VERDICT issuers ca.example')
    def test_trailing_dot_and_long_label(self):
        for domain in ('ca.example.', 'a' * 64 + '.example'):
            self.assert_record('CAA 0 issue "' + domain + '"', 'bad-issue', 1)
    def test_help_joined_words(self):
        for width in ('40', '120'):
            with patch.dict('os.environ', {'COLUMNS': width}), contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(['--help']), 0)
                self.assertIn('usage: caa-rr-check [--name NAME] FILE', ' '.join(out.getvalue().split()))
    def test_unknown_flag_exit_2(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(['--nope']), 2); self.assertEqual(len(err.getvalue().splitlines()), 1)
        with contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(['--nope', '--help']), 2)
            self.assertEqual(len(err.getvalue().splitlines()), 1)
            self.assertEqual(out.getvalue(), '')
    def test_newline_argument_one_line(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(['bad\nname']), 2); self.assertEqual(err.getvalue(), 'caa-rr-check: usage error\n')
    def test_module_and_cli_module(self):
        expected = 'L1 INFO issue: issuer ca.example params 0\nL2 INFO iodef: scheme https host report.example\n'
        for module in ('caa_rr_check', 'caa_rr_check.cli'):
            result = subprocess.run([sys.executable, '-B', '-m', module, 'samples/clean-caa.txt'], capture_output=True, text=True)
            self.assertEqual((result.returncode, result.stdout), (0, expected))
        with patch('caa_rr_check.cli.main', side_effect=AssertionError):
            importlib.reload(importlib.import_module('caa_rr_check.__main__'))
        calls = []
        def trace(frame, event, arg):
            if event == 'call' and frame.f_code.co_name == 'main' and frame.f_globals.get('__name__') == 'caa_rr_check.cli':
                calls.append('main')
        previous = sys.getprofile()
        try:
            sys.setprofile(trace)
            importlib.reload(importlib.import_module('caa_rr_check.cli'))
        finally:
            sys.setprofile(previous)
        self.assertEqual(calls, [])
    def test_bad_sample_exit_1(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(['samples/bad-caa.txt']), 1); self.assertIn('bad-issue', out.getvalue())
    def test_unreadable_and_limits(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(['samples']), 2)
        with patch.object(Path, 'read_bytes', return_value=b'\xff'), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(['invalid.txt']), 2)
        for data in (b'\xff', b'x\n' * 201, b'x' * 65537):
            with self.assertRaises(ValueError): check_text(data)
    def test_fuzz_short_random(self):
        rng = random.Random(42)
        for _ in range(200):
            data = bytes(rng.randrange(128) for _ in range(rng.randrange(81)))
            lines, status = check_text(data, 'example.com')
            self.assertIn(status, (0, 1))
            for line in lines:
                self.assertTrue(line.startswith(('L', 'VERDICT')))
                self.assertNotIn('\n', line)

    def test_project_tree_is_clean(self):
        root = Path(__file__).resolve().parents[1]
        self.assertIsNone(project_tree_problem(root))

    def test_git_directory_nul_is_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            git_dir = root / '.git'
            git_dir.mkdir()
            (git_dir / 'index').write_bytes(b'\0')
            (root / 'README.md').write_text('ok\n', encoding='utf-8')
            self.assertIsNone(project_tree_problem(root))

    def test_git_file_is_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / '.git').write_text('gitdir: ../other\n', encoding='utf-8')
            (root / 'README.md').write_text('ok\n', encoding='utf-8')
            self.assertIsNone(project_tree_problem(root))

    def test_project_file_nul_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'bad.txt').write_bytes(b'a\0b')
            self.assertEqual(project_tree_problem(root), 'NUL in bad.txt')

    def test_git_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / 'outside'
            target.mkdir()
            (root / '.git').symlink_to(target, target_is_directory=True)
            self.assertEqual(project_tree_problem(root), 'unexpected generated file: .git')

if __name__ == '__main__':
    unittest.main()
