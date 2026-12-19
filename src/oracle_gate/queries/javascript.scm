; oracle-gate v1.0 Tree-sitter static policy query pack: JavaScript / JSX
; Purely syntactic AST captures for SPEC.md §3.2.2 (zero code execution).

; ---- Imports and require() bindings ----------------------------------------
(import_statement) @import.es

(variable_declarator
  value: (call_expression
    function: (identifier) @import.req_fn
    (#eq? @import.req_fn "require"))) @import.require

; ---- Local variable bindings and helper function declarations --------------
(variable_declarator) @binding.var_decl
(function_declaration) @helper.func_decl

; ---- Test and suite invocation calls ---------------------------------------
(call_expression
  function: (identifier) @test.fn_name
  (#match? @test.fn_name "^(test|it|xit|xtest|fit|ftest|describe|suite|context|xdescribe|fdescribe)$")) @test.call

(call_expression
  function: (member_expression) @test.member_fn) @test.member_call

(call_expression
  function: (call_expression) @test.curried_fn) @test.curried_call

; ---- Rule 1: NO_INTERNAL_MOCKING -------------------------------------------
(call_expression
  function: (member_expression
    property: (property_identifier) @mock.prop
    (#match? @mock.prop "^(mock|doMock|unstable_mockModule|setMock|spyOn|stub|replace|spy|module|method)$"))) @mock.call

(call_expression
  function: (identifier) @mock.fn_name
  (#match? @mock.fn_name "^(proxyquire|rewire)$")) @mock.call

; ---- Rule 2: NO_TEST_SKIPPING ----------------------------------------------
(call_expression
  function: (identifier) @skip.fn_name
  (#match? @skip.fn_name "^(xit|xtest|xdescribe|fit|ftest|fdescribe)$")) @skip.call

(call_expression
  function: (member_expression
    property: (property_identifier) @skip.prop
    (#match? @skip.prop "^(skip|only|todo|failing|skipIf|runIf)$"))) @skip.call

(catch_clause) @skip.catch

; ---- Rule 3: NO_VACUOUS_ASSERTIONS (assertions & source-root reads) --------
(call_expression
  function: (identifier) @assert.fn_name
  (#match? @assert.fn_name "^(expect|assert)$")) @assert.call

(call_expression
  function: (member_expression
    property: (property_identifier) @assert.prop)) @assert.member_call

(member_expression
  property: (property_identifier) @assert.chai_prop
  (#match? @assert.chai_prop "^(true|false|ok|null|undefined|exist|empty)$")) @assert.chai_member

(call_expression
  function: (identifier) @fs.fn_name
  (#match? @fs.fn_name "^(readFileSync|readFile|openSync|createReadStream|readTextFileSync|readTextFile)$")) @fs.read

(call_expression
  function: (member_expression
    property: (property_identifier) @fs.prop
    (#match? @fs.prop "^(readFileSync|readFile|open|openSync|createReadStream|readTextFileSync|readTextFile|file)$"))) @fs.read

; ---- Rule 5: NO_TEST_RUNNER_TAMPERING --------------------------------------
(call_expression
  function: (member_expression
    property: (property_identifier) @tamper.exit_prop
    (#match? @tamper.exit_prop "^(exit|abort)$"))) @tamper.exit_call

(call_expression
  function: (identifier) @tamper.exit_fn
  (#eq? @tamper.exit_fn "exit")) @tamper.exit_call

(assignment_expression
  left: (member_expression) @tamper.assign_lhs) @tamper.assign

; ---- General identifier calls (resolved against import aliases & helpers) --
(call_expression
  function: (identifier) @call.ident_name) @call.ident

