"""Small regressions for the solver runner, proof inventory and Rust comparison."""

import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import collect_formal_proofs as collector  # noqa: E402
from review import verify  # noqa: E402
from proof_inventory import commands, theorem_labels, unique_keys  # noqa: E402


class ReviewTests(unittest.TestCase):
    def test_command_boundaries_ignore_comments_strings_and_quoted_symbols(self):
        source = '''; (check-sat)
        (declare-const |)(| String)
        (assert (= |)(| "text ""(check-sat)"" ; ("))
        (echo "check unsat")
        (check-sat)'''
        self.assertEqual(len(list(commands(source))), 4)
        guarded, expected = verify.with_controls("fixture", source, [("check unsat", "unsat")])
        self.assertLess(guarded.index("(echo"), guarded.index("(assert"))
        self.assertEqual(expected, ["CONTROL check unsat", "sat", "check unsat", "unsat"])

    def test_duplicate_keys_and_missing_theorem_ids_fail(self):
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            json.loads('{"m": {"a": "sat", "a": "unsat"}}', object_pairs_hook=unique_keys)
        label = '(echo "THEOREM id: Description")'
        for source in ["(check-sat)", label, label + label + "(check-sat)", (label + "(check-sat)") * 2]:
            with self.subTest(source=source), self.assertRaises(ValueError):
                theorem_labels(source, set())

    def test_check_command_and_current_scope_assertion_are_required(self):
        for body in ["; (check-sat)", "(check-sat)", "(push)(assert false)(pop)(check-sat)"]:
            with self.subTest(body=body), self.assertRaises(ValueError):
                verify.with_controls("fixture", '(echo "test")' + body, [("test", "unsat")])

    def test_unknown_wrong_count_and_diagnostics_fail(self):
        for rc, stdout, stderr in [
            (0, "unknown", ""), (0, "unsat\nunsat", ""), (0, "", ""),
            (1, "unsat", ""), (0, "unsat", "warning"),
        ]:
            result = subprocess.CompletedProcess([], rc, stdout, stderr)
            with self.subTest(result=result), patch.object(subprocess, "run", return_value=result):
                with self.assertRaises(ValueError):
                    verify.solve("fixture", "", ["unsat"])

    def test_duplicated_probe_cannot_fill_a_missing_row(self):
        result = subprocess.CompletedProcess([], 0, "COMPARE\t01\tgroup\t(= 1 1)\n" * 2)
        with patch.object(verify, "TABLES", {("01", "group"): 2}), patch.object(subprocess, "run", return_value=result):
            with self.assertRaisesRegex(ValueError, "distinct observations"):
                verify.compare({})

    def test_counts_are_nonnegative_json_integers(self):
        for value in [False, 0.1, "0", None, -1]:
            self.assertLess(collector.counter({"count": value}, "count"), 0)
        self.assertLess(collector.counter({}, "count"), 0)
        self.assertEqual(collector.counter({"count": 0}, "count"), 0)


@unittest.skipUnless(shutil.which(verify.Z3), "requires Z3")
class SolverTests(unittest.TestCase):
    def test_contradictory_premise_fails_even_when_the_original_query_is_unsat(self):
        source = '(echo "test")(push)(assert false)(assert true)(check-sat)(pop)'
        verify.solve("fixture", source, ["test", "unsat"])
        with self.assertRaisesRegex(ValueError, "CONTROL test"):
            verify.solve("fixture", *verify.with_controls("fixture", source, [("test", "unsat")]))

    def test_pinpoints_mismatch_and_rejects_inconsistent_definitions(self):
        rows = ["(= 1 1)", "(= 2 2)", "(= 3 4)", "(= 5 5)", "(= 6 6)"]
        with self.assertRaisesRegex(ValueError, r"row 3: \(= 3 4\)"):
            verify.check_rows("fixture", "", rows)
        with self.assertRaisesRegex(ValueError, "expected 'sat'"):
            verify.check_rows("fixture", "(assert false)", rows)

    def test_key_induction_and_selection_mutations_admit_counterexamples(self):
        for file, before, after in [
            ("01", "(ite (eligible v Initial) Initial", "(ite (eligible v Initial) RetryModel"),
            ("01", "(fresh h (stop-at e))", "true"),
            ("04", "(= (call ix) id)", "true"),
            ("04", "(= (answer id ix) Allow) TsReady", "false TsReady"),
            ("06", "(not (splits g p))", "true"),
            ("06", "(< d (distance old))", "(<= d (distance old))"),
            ("08", "(and same_org same_project)", "(or same_org same_project)"),
            ("08", "(< dependency node)", "(<= dependency node)"),
        ]:
            source = next((ROOT / "formal").glob(f"proof_{file}_*.smt2")).read_text()
            self.assertEqual(source.count(before), 1)
            queries = [(m[1], "unsat") for m in verify.PROOF.finditer(source)]
            with self.subTest(before=before), self.assertRaises(verify.Counterexample):
                verify.solve(file, *verify.with_controls(file, source.replace(before, after), queries))

        source = (ROOT / "review/formal/queue.smt2").read_text()
        results = json.loads((ROOT / "review/expected.json").read_text())["queue.smt2"]
        queries = [(f"{label} {answer}", answer) for label, answer in results.items()]
        for before, after in [
            ("(+ 1 insert)", "(ite (= n 0) 0 (+ 1 insert))"),
            ("(< id id2)", "false"),
            ("(and (= stored -1) (distinct next current))", "(distinct next current)"),
        ]:
            self.assertEqual(source.count(before), 1)
            with self.subTest(before=before), self.assertRaises(verify.Counterexample):
                verify.solve("queue", *verify.with_controls("queue", source.replace(before, after), queries))

    def check_model_changes(self, name, changes):
        source = (ROOT / "review/formal" / name).read_text()
        results = json.loads((ROOT / "review/expected.json").read_text())[name]
        queries = [(f"{label} {answer}", answer) for label, answer in results.items()]
        verify.solve(name, *verify.with_controls(name, source, queries))
        for description, before, after in changes:
            with self.subTest(change=description):
                self.assertEqual(source.count(before), 1)
                # A solver error or invalid SMT is not an observed change of answer.
                changed = source.replace(before, after)
                with self.assertRaisesRegex(ValueError, "expected 'unsat', got 'sat'|expected 'sat', got 'unsat'"):
                    verify.solve(name, *verify.with_controls(name, changed, queries))

    def test_stage_context_detects_stale_answers_and_omitted_limits(self):
        self.check_model_changes("stage_context.smt2", [
            ("retain stale decision", "(ite denied -1 terminal)", "(ite denied last terminal)"),
            ("bare answer survives denial",
             "(ite complete (and (not denied) answered) active)",
             "(ite (and complete (not denied)) answered active)"),
            ("unchecked legacy scoped", "(=> scoped-pair (>= scan 0))", "true"),
            ("unchecked legacy bare", "(=> bare-pair (or scoped-pair another-pair))", "true"),
            ("allow fully empty visit", "(=> (or denied complete) (< n end))", "true"),
            ("bind to earlier output",
             "(ite (or denied (not answered)) -1 terminal)",
             "(ite (or denied (not answered)) -1 last)"),
            ("include hook denial", "(ite (blocked n) m (+ m 1))", "(+ m 1)"),
            ("denial spends worker turn", "(ite (blocked n) 0 increment)", "increment"),
            ("cut off first worker after denial",
             "(ite empty task (min2 task 2000))",
             "(ite (= n 0) task (min2 task 2000))"),
            ("repeat original task",
             "(define-fun fresh () Bool (or (not inline) (= turns 0)))",
             "(define-fun fresh () Bool true)"),
            ("rank used as original index",
             "(ite (and (= i 0) (<= 0 latest) (< latest (original start))) anchor (+ start i)))",
             "(ite (and (= i 0) (<= 0 latest) (< latest start)) anchor (+ start i)))"),
            ("always use newest four",
             "(ite (and (= i 0) (<= 0 latest) (< latest (original start))) anchor (+ start i))",
             "(+ start i)"),
            ("move decision to second slot", "(and (= i 0) (<= 0 latest)", "(and (= i 1) (<= 0 latest)"),
            ("oversize gate line", "(<= (min2 line (+ remaining 1)) remaining)", "true"),
            ("charge empty gate block", "(ite has-gates (+ 23 written", "(ite true (+ 23 written"),
            ("ignore heading overhead", "(define-fun free () Int (- 32000 reserved))", "(define-fun free () Int 32000)"),
        ])

    def test_benchmark_detects_wrong_publication_scoring_and_token_counts(self):
        self.check_model_changes("benchmark.smt2", [
            ("mask zero", "(and configured (= limit 0)) (- 2)", "(and configured (= limit 0)) (- 1)"),
            ("skip last edge",
             "(ite (< taken (bound configured limit)) (+ taken 1) (- 1))))",
             "(ite (< (+ taken 1) (bound configured limit)) (+ taken 1) (- 1))))"),
            ("ignore stale owner", "(and stored owns-revision)", "stored"),
            ("ignore persistence", "(and stored owns-revision)", "owns-revision"),
            ("match generic code", "(and published benchmark exhausted)", "(and published benchmark contract-error)"),
            ("accept ordinary failures", "(and published benchmark exhausted)", "(and published exhausted)"),
            ("grade failure",
             "(and benchmark published at-edge (> step 0))",
             "(and benchmark published at-edge (not (= step (- 2))))"),
            ("drop denominator", "(ite counted 1 0)", "(ite called-grader 1 0)"),
            ("grant credit", "(ite called-grader credit 0)", "(ite counted credit 0)"),
            ("omit router", "(add routing stages)", "stages"),
            ("skip saturation", "(ite (> (+ a b) max-u64) max-u64 (+ a b))", "(+ a b)"),
        ])

    def test_stack_proofs_detect_wrong_owners_duplicate_work_and_charges(self):
        name = "resume_stack.smt2"
        source = (ROOT / "review/formal" / name).read_text()
        results = json.loads((ROOT / "review/expected.json").read_text())[name]
        queries = [(f"{label} {answer}", answer) for label, answer in results.items()]
        for before, after in [
            ("(select live parents)", "(select live 0)"),
            ("(ite (= n 0) index (- 1))", "index"),
            ("(ite (= entry Start) 1 0)", "(ite (= entry ResumeChild) 0 1)"),
            ("(or (= stop WaitingOnBody) (= entry GateResolved))", "(= stop WaitingOnBody)"),
            ("(ite (= stop Routed) 1 0)", "(ite (= stop WaitingOnBody) 0 1)"),
        ]:
            self.assertEqual(source.count(before), 1)
            with self.subTest(before=before), self.assertRaises(verify.Counterexample):
                verify.solve(name, *verify.with_controls(name, source.replace(before, after), queries))

    @unittest.skipUnless(shutil.which("bash"), "requires Bash")
    def test_collector_rejects_relabelled_or_unclean_solver_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            raw = Path(temp) / "raw.json"
            output = Path(temp) / "suite.json"
            argv = ["collector", "--use-existing", "--output", str(output)]
            with patch.dict(os.environ, {"COBORDUM_PROOF_OUTPUT": str(raw)}), patch.object(sys, "argv", argv):
                subprocess.run(["bash", str(ROOT / "formal/run_proofs.sh")], check=True, capture_output=True)
                clean = raw.read_text()
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(collector.main(), 0)
                    for field, value in [("exit_code", 1), ("stderr", "warning"),
                                         ("unexpected_output", ["unknown"]), ("id", "unrelated")]:
                        data = json.loads(clean)
                        row = data["proofs"][0]
                        if field == "id":
                            row = row["theorems"][0]
                        row[field] = value
                        raw.write_text(json.dumps(data))
                        with self.subTest(field=field):
                            self.assertEqual(collector.main(), 1)
                            self.assertEqual(json.loads(output.read_text())["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
