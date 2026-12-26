<?php

declare(strict_types=1);

/** A limit is an explicit result, independent of any localized message or file name. */

final class EgfLimit implements Stringable
{
    public function __construct(public string $message, public string $code = "unavailable")
    {
    }

    public function __toString(): string
    {

        return $this->message;
    }
}

function egfContext(string|EgfLimit $problem, string $where): string|EgfLimit
{
    $message = $where . ": " . (string) $problem;

    return $problem instanceof EgfLimit ? new EgfLimit($message, $problem->code) : $message;
}

function egfIssue(array &$errors, string|EgfLimit $message): void
{
    if (count($errors) < MAX_EGF_CHECK_ERRORS)
    {
        $errors[] = $message;
    }

    elseif ( is_string($message) )
    {
        // Even when the limit is reached, preserve a first proven violation.

        foreach ($errors as $previous)
        {
            if ( is_string($previous) )
            {

                return;
            }
        }

        $errors[0] = $message;
    }
}

function egfReport(array $issues, array $additional = []): array
{
    $errors = $limits = $diagnostics = [];

    foreach ($issues as $issue)
    {
        $limited = $issue instanceof EgfLimit;
        $message = (string) $issue;

        if ($limited)
        {
            if (isset($limits[$message]) || count($limits) >= MAX_EGF_CHECK_ERRORS)
            {

                continue;
            }

            $limits[$message] = $message;
        }

        else
        {
            if (isset($errors[$message]) || count($errors) >= MAX_EGF_CHECK_ERRORS)
            {

                continue;
            }

            $errors[$message] = $message;
        }

        $diagnostics[] = [
            "severity" => $limited ? "limitation" : "error",
            "code"     => $limited ? $issue->code : "nonconformity",
            "message"  => $message,
        ];
    }

    $incomplete = $limits || !empty($additional["unverified_checks"]);
    $status     = $errors ? "invalid" : ($incomplete ? "incomplete" : "valid");

    if ( isset($additional["version"]) )
    {
        $v                           = $additional["version"];
        $additional["version_state"] =
            $v === ""
                ? "missing"
                : ( !preg_match("/^[0-9]+\\.[0-9]+$/D", $v)
                    ? "malformed"
                    : (isSupportedEgfVersion($v)
                        ? "supported"
                        : "unsupported") );
    }

    return [
        "warnings"                 => [],
        "information"              => [],
        "status"                   => $status,
        "valid"                    => $status === "valid",
        "errors"                   => array_values($errors),
        "limitations"              => array_values($limits),
        "diagnostic_limit_reached" => count($issues) >= MAX_EGF_CHECK_ERRORS,
        "diagnostics"              => $diagnostics,
    ] + $additional;
}

/** Legacy helper for callers passing old free-text arrays. Neither engine uses it. */

function egfBuildReport(array $issues, array $additional = []): array
{
    foreach ($issues as &$issue)
    {
        if (
            is_string($issue) &&
            ( str_starts_with($issue, "Safety policy:") ||
                str_starts_with($issue, "Verification unavailable:") )
        )
        {
            $issue = new EgfLimit($issue, "legacy");
        }
    }

    unset($issue);

    return egfReport($issues, $additional);
}
