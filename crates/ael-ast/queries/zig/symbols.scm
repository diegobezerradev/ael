; Zig symbol and import extraction query.

(function_declaration) @function

(variable_declaration) @var_decl

(test_declaration) @test_decl

(using_namespace_declaration) @usingnamespace

(builtin_function
  (builtin_identifier) @builtin
  (arguments
    (string) @arg)) @builtin_call
