<?php

declare(strict_types=1);

/**
 * Noninteractive EGF validator for CI, scripts and local testing.
 * php validate.php --json /path/to/game.egf
 * Exit codes: 0 pass, 1 non-conforming, 2 unable to finish verification, 3 CLI usage/error.
 */

if (PHP_SAPI !== "cli")
{
    http_response_code(404);

    exit();
}

require_once __DIR__ . "/egf_validator.php";

$arguments = $argv;
array_shift($arguments);
$json = false;
$mode = "auto";

$modeOptions = [
    "--extended"   => "extended",
    "--limited"    => "limited",
    "--etendu"     => "extended",
    "--non-etendu" => "limited",
];

foreach ($modeOptions as $option => $selection)
{
    $position = array_search($option, $arguments, true);

    if ($position === false)
    {

        continue;
    }

    if ($mode !== "auto")
    {
        fwrite(STDERR, "Choose only one validation mode.\n");

        exit(3);
    }

    $mode = $selection;
    array_splice($arguments, $position, 1);
}

if ( ( $position = array_search("--json", $arguments, true) ) !== false )
{
    $json = true;
    array_splice($arguments, $position, 1);
}

if ( count($arguments) !== 1 || str_starts_with($arguments[0], "--") )
{
    fwrite(STDERR, "Usage: php validate.php [--json] [--extended|--limited] <file.egf>\n");

    exit(3);
}

try
{
    $report = validateEgfPackage($arguments[0], $mode);
}
catch (Throwable $exception)
{
    fwrite(STDERR, "Technical error: " . $exception->getMessage() . "\n");

    exit(3);
}

if ($json)
{
    echo json_encode(
        $report,
        JSON_PRETTY_PRINT |
            JSON_UNESCAPED_SLASHES |
            JSON_UNESCAPED_UNICODE |
            JSON_INVALID_UTF8_SUBSTITUTE |
            JSON_THROW_ON_ERROR,
    ) . "\n";
}

else
{
    $limitedPass =
        $report["status"] === "incomplete" &&
        ($report["mode"] ?? "") === "limited" &&
        empty($report["errors"]) &&
        empty($report["limitations"]);
    echo ( $limitedPass ? "INCOMPLETE - limited checks passed" : strtoupper($report["status"]) ) .
        " (" .
        ($report["mode"] ?? $mode) .
        ")\n";

    if ( isset($report["version"]) )
    {
        echo "EGF: " . $report["version"] . "\n";
    }

    foreach ($report["errors"] as $error)
    {
        echo "[INVALID] " . $error . "\n";
    }

    foreach ($report["limitations"] as $issue)
    {
        echo "[INCOMPLETE] " . $issue . "\n";
    }

    foreach ($report["warnings"] as $message)
    {
        echo "[WARNING] " . $message . "\n";
    }

    foreach ($report["information"] as $message)
    {
        echo "[INFO] " . $message . "\n";
    }

    if ($report["diagnostic_limit_reached"])
    {
        echo "[NOTICE] Diagnostic limit reached. Correct the reported issues and run validation again.\n";
    }

    foreach ($report["unverified_checks"] ?? [] as $check)
    {
        echo "[NOT CHECKED] " . $check . "\n";
    }
}

exit(
    match ($report["status"])
    {
        "valid"   => 0,
        "invalid" => 1,
        default   => 2,
    }
);
