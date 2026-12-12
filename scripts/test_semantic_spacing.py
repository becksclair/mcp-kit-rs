"""Focused regression tests for scripts/semantic_spacing.py."""

from __future__ import annotations

from pathlib import Path
import unittest

from semantic_spacing import Analyzer, apply_insertions


class SemanticSpacingTests(unittest.TestCase):
    def test_keeps_consecutive_guards_together_and_separates_following_steps(self) -> None:
        fixture = """fn build(a: bool, b: bool) {
    if a {
        return;
    }
    if b {
        return;
    }
    prepare();
    for item in items {
        process(item);
    }
    finish();
}
"""
        path = Path("fixture.rs")
        violations = Analyzer(path, fixture).run()

        self.assertEqual(
            [(v.insert_before_line, v.rule) for v in violations],
            [(8, "guard-to-continuation"), (12, "multiline-control-flow")],
        )
        self.assertEqual(Analyzer(path, apply_insertions(fixture, violations)).run(), [])

    def test_preserves_unicode_line_separator_literals_and_is_idempotent(self) -> None:
        fixture = (
            "#[test]\n"
            "fn unicode_line_sep() {\n"
            '    let raw = r#"a\u2028b"#;\n'
            "    assert_eq!(raw.len(), 5);\n"
            "}\n"
        )

        violations = Analyzer(Path("fixture.rs"), fixture).run()
        updated = apply_insertions(fixture, violations)

        self.assertEqual([(v.insert_before_line, v.rule) for v in violations], [(4, "test-assertions")])
        self.assertIn('r#"a\u2028b"#', updated)
        self.assertEqual(
            updated,
            (
                "#[test]\n"
                "fn unicode_line_sep() {\n"
                '    let raw = r#"a\u2028b"#;\n'
                "\n"
                "    assert_eq!(raw.len(), 5);\n"
                "}\n"
            ),
        )
        self.assertEqual(Analyzer(Path("fixture.rs"), updated).run(), [])

    def test_checks_braced_let_initializer_blocks(self) -> None:
        fixture = (
            "fn f(ok: bool) -> i32 {\n"
            "    let value = {\n"
            "        if !ok {\n"
            "            return 0;\n"
            "        }\n"
            "        42\n"
            "    };\n"
            "\n"
            "    value\n"
            "}\n"
        )

        violations = Analyzer(Path("fixture.rs"), fixture).run()

        self.assertEqual(
            [(v.insert_before_line, v.rule) for v in violations],
            [(6, "guard-to-continuation")],
        )


if __name__ == "__main__":
    unittest.main()
