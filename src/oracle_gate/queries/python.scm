; oracle-gate v1.0 Tree-sitter static policy query pack: Python
; Purely syntactic AST captures for SPEC.md §3.2.2 (zero code execution).

; ---- Imports (syntactic single-file module binding resolution) -------------
(import_statement) @import.stmt
(import_from_statement) @import.from

; ---- Local constant and alias bindings -------------------------------------
(assignment
  left: (identifier) @binding.name
  right: (_) @binding.value) @binding.assign

(for_statement
  left: (identifier) @binding.for_var
  right: (_) @binding.for_iter) @binding.for_loop

; ---- Test functions, classes, and decorators -------------------------------
(function_definition) @def.function
(class_definition) @def.class
(decorator) @def.decorator

; ---- Rule 1: NO_INTERNAL_MOCKING -------------------------------------------
(call
  function: (identifier) @mock.callee_name
  (#match? @mock.callee_name "^(patch|setattr|delattr)$")) @mock.call

(call
  function: (attribute
    attribute: (identifier) @mock.callee_attr
    (#match? @mock.callee_attr "^(patch|object|dict|multiple|setattr|delattr|setitem|delitem|spy|stub)$"))) @mock.call

(assignment
  left: (subscript
    value: (attribute
      attribute: (identifier) @mock.modules_attr
      (#eq? @mock.modules_attr "modules")))) @mock.sys_modules_assign

(assignment
  left: (attribute) @mock.attr_lhs) @mock.attr_assign

; ---- Rule 2: NO_TEST_SKIPPING ----------------------------------------------
(decorator
  (call
    function: (attribute
      attribute: (identifier) @skip.dec_attr
      (#match? @skip.dec_attr "^(skip|skipif|skipIf|skipUnless|xfail|expectedFailure)$")))) @skip.decorator

(decorator
  (attribute
    attribute: (identifier) @skip.dec_attr
    (#match? @skip.dec_attr "^(skip|skipif|skipIf|skipUnless|xfail|expectedFailure)$"))) @skip.decorator

(decorator
  (call
    function: (identifier) @skip.dec_name
    (#match? @skip.dec_name "^(skip|skipif|skipIf|skipUnless|xfail|expectedFailure)$"))) @skip.decorator

(decorator
  (identifier) @skip.dec_name
  (#match? @skip.dec_name "^(skip|skipif|skipIf|skipUnless|xfail|expectedFailure)$")) @skip.decorator

(call
  function: (attribute
    attribute: (identifier) @skip.call_attr
    (#match? @skip.call_attr "^(skip|xfail|importorskip|skipTest|SkipTest|suppress|param)$"))) @skip.call

(call
  function: (identifier) @skip.call_name
  (#match? @skip.call_name "^(skip|xfail|importorskip|SkipTest|suppress)$")) @skip.call

(assignment
  left: (identifier) @skip.pytestmark_name
  (#eq? @skip.pytestmark_name "pytestmark")) @skip.pytestmark

(except_clause) @skip.except

; ---- Rule 3: NO_VACUOUS_ASSERTIONS (assertions & source-root reads) --------
(assert_statement) @assert.stmt

(call
  function: (attribute
    attribute: (identifier) @assert.attr_name
    (#match? @assert.attr_name "^(assert.*|fail|raises|warns|deprecated_call)$"))) @assert.call

(call
  function: (identifier) @assert.fn_name
  (#match? @assert.fn_name "^(assert_that|expect|fail|raises|warns)$")) @assert.call

(call
  function: (identifier) @fs.fn_name
  (#match? @fs.fn_name "^(open)$")) @fs.read

(call
  function: (attribute
    attribute: (identifier) @fs.attr_name
    (#match? @fs.attr_name "^(open|read_text|read_bytes|getsource|getsourcelines)$"))) @fs.read

; ---- Rule 5: NO_TEST_RUNNER_TAMPERING --------------------------------------
(function_definition
  name: (identifier) @tamper.hook_name
  (#match? @tamper.hook_name "^pytest_")) @tamper.hook_def

(decorator
  (call
    function: (attribute
      attribute: (identifier) @tamper.hookimpl_attr
      (#eq? @tamper.hookimpl_attr "hookimpl")))) @tamper.hook_decorator

(decorator
  (attribute
    attribute: (identifier) @tamper.hookimpl_attr
    (#eq? @tamper.hookimpl_attr "hookimpl"))) @tamper.hook_decorator

(decorator
  (call
    function: (identifier) @tamper.hookimpl_name
    (#eq? @tamper.hookimpl_name "hookimpl"))) @tamper.hook_decorator

(decorator
  (identifier) @tamper.hookimpl_name
  (#eq? @tamper.hookimpl_name "hookimpl")) @tamper.hook_decorator

(identifier) @tamper.report_ident
  (#match? @tamper.report_ident "^(TestReport|BaseReport|CollectReport|_pytest)$")

(call
  function: (attribute
    attribute: (identifier) @tamper.exit_attr
    (#match? @tamper.exit_attr "^(exit|_exit|quit|register|unregister)$"))) @tamper.exit_call

(call
  function: (identifier) @tamper.exit_name
  (#match? @tamper.exit_name "^(exit|_exit|quit)$")) @tamper.exit_call

(raise_statement) @tamper.raise_stmt

(assignment
  left: (attribute
    attribute: (identifier) @tamper.assign_attr
    (#match? @tamper.assign_attr "^(exitstatus|outcome)$"))) @tamper.attr_assign

; ---- General identifier calls (resolved against import aliases & helpers) --
(call
  function: (identifier) @call.ident_name) @call.ident

(call
  function: (attribute
    object: (identifier) @call.self_obj
    attribute: (identifier) @call.self_attr
    (#match? @call.self_obj "^(self|cls)$"))) @call.self


