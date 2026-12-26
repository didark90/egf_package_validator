<?php

declare(strict_types=1);

require_once __DIR__ . "/egf_validator.php";

header("Content-Type: text/html; charset=UTF-8");
header("X-Content-Type-Options: nosniff");
header("Cache-Control: no-store");
header(
    "Content-Security-Policy: default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
);

const MAX_UPLOAD_BYTES = 100 * 1024 * 1024;

function h(string $text): string
{

    return htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, "UTF-8");
}

$modes = [
    "auto"     => "Automatic",
    "extended" => "Extended",
    "limited"  => "Limited (compatibility)",
];

$postedMode    = $_POST["validation_mode"] ?? "auto";
$requestedMode = is_string($postedMode) ? egfNormalizeMode($postedMode) : "auto";

if ( !isset($modes[$requestedMode]) )
{
    $requestedMode = "auto";
}

$title         = "EGF Package Validator";
$report        = $uploadError = null;
$fileName      = "";
$receivedBytes = 0;

if ( ($_SERVER["REQUEST_METHOD"] ?? "GET") === "POST" )
{
    $file  = $_FILES["egf_file"] ?? null;
    $codes = [
        UPLOAD_ERR_INI_SIZE   => "The file exceeds upload_max_filesize.",
        UPLOAD_ERR_FORM_SIZE  => "The file exceeds the form limit.",
        UPLOAD_ERR_PARTIAL    => "The upload was interrupted. Try again.",
        UPLOAD_ERR_NO_FILE    => "Select a file.",
        UPLOAD_ERR_NO_TMP_DIR => "The temporary directory is missing.",
        UPLOAD_ERR_CANT_WRITE => "Unable to write the temporary file.",
        UPLOAD_ERR_EXTENSION  => "A PHP extension stopped the upload.",
    ];

    if ( !is_array($file) )
    {
        $uploadError = "No file received. Check the PHP upload_max_filesize and post_max_size limits.";
    }

    elseif (
        !is_int($file["error"] ?? null) ||
        !is_string($file["name"] ?? null) ||
        !is_string($file["tmp_name"] ?? null) ||
        !is_int($file["size"] ?? null)
    )
    {
        $uploadError = "Invalid upload.";
    }

    elseif ($file["error"] !== UPLOAD_ERR_OK)
    {
        $uploadError = $codes[$file["error"]] ?? "Upload failed.";
    }

    else
    {
        $fileName      = $file["name"];
        $receivedBytes = $file["size"];

        if (strtolower( pathinfo($fileName, PATHINFO_EXTENSION) ) !== "egf")
        {
            $uploadError = "Choose a file with the .egf extension.";
        }

        elseif ($receivedBytes <= 0)
        {
            $uploadError = "The file is empty.";
        }

        elseif ($receivedBytes > MAX_UPLOAD_BYTES)
        {
            $uploadError = "The file exceeds the 100 MiB limit.";
        }

        elseif ( !is_uploaded_file($file["tmp_name"]) )
        {
            $uploadError = "Invalid HTTP upload.";
        }

        else
        {
            try
            {
                $report = validateEgfPackage($file["tmp_name"], $requestedMode);
            }
            catch (Throwable $e)
            {
                error_log( "EGF validation error: " . $e->getMessage() );
                $uploadError = "A technical error interrupted validation.";
            }
        }
    }
}

$headings = [
    "valid"      => "Checks passed",
    "invalid"    => "Non-conforming package",
    "incomplete" => "Verification incomplete",
];

$groups = [
    "errors"            => "Non-conformities",
    "limitations"       => "Technical limitations",
    "warnings"          => "Warnings that do not affect the verdict",
    "information"       => "Observations",
    "unverified_checks" => "Checks not performed",
];

$capabilities = [
    "ZIP"       => class_exists("ZipArchive"),
    "SimpleXML" => function_exists("simplexml_load_string"),
    "zlib"      => function_exists("inflate_init"),
    "iconv"     => function_exists("iconv"),
    "proc_open" => is_callable("proc_open"),
];

$modeDescription = egfNativeExtensionsAvailable()
    ? "Automatic mode uses the extended engine on this server."
    : "Automatic mode is limited on this server and cannot confirm conformity.";

if ($report !== null)
{
    $status  = $report["status"];
    $summary = [
        "Title"  => $report["metadata"]["title"] ?? null,
        "Mode"   => $modes[$report["mode"] ?? $requestedMode],
        "EGF"    => $report["version"] ?? null,
        "Scenes" => $report["stats"]["scenes"] ?? null,
    ];

    $json = json_encode(
        $report + [
            "filename" => $fileName,
            "bytes"    => $receivedBytes
        ],
        JSON_PRETTY_PRINT |
            JSON_UNESCAPED_SLASHES |
            JSON_UNESCAPED_UNICODE |
            JSON_INVALID_UTF8_SUBSTITUTE |
            JSON_THROW_ON_ERROR,
    );
}

?>
<!doctype html>
<html lang="en">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title><?= h($title) ?></title>
        <link rel="stylesheet" href="./style.css">
    </head>
    <body>
        <main>
            <header>EGF 1.0 / 1.1</header>
            <h1><?= h($title) ?></h1>

            <p class="intro">
                Check the ZIP archive, manifest, scenes, XML references and media in your game.
            </p>

            <?php
            if ($uploadError !== null)
            {
                ?>
                <section class="result invalid" role="alert">
                    <h2>Unable to check the file</h2>
                    <p><?= h($uploadError) ?></p>
                </section>
                <?php
            }

            elseif ($report !== null)
            {
                ?>
                <section class="result <?= h($status) ?>" aria-labelledby="outcome">
                    <h2 id="outcome"><?= h($headings[$status]) ?></h2>
                    <p>
                        <strong><?= h($fileName) ?></strong>
                        · <?= number_format($receivedBytes / 1024, 1, ".", ",") ?> KiB
                    </p>

                    <dl>
                        <?php
                        foreach ($summary as $field => $value)
                        {
                            if ($value === null || $value === "")
                            {

                                continue;
                            }

                            ?>
                            <div>
                                <dt><?= h($field) ?></dt>
                                <dd><?= h( (string) $value ) ?></dd>
                            </div>
                            <?php
                        }

                        ?>
                    </dl>

                    <?php
                    if ($status === "valid")
                    {
                        ?>
                        <p>The checks found no errors. The game was not played.</p>
                        <?php
                    }

                    elseif ($status === "incomplete")
                    {
                        ?>
                        <p>Conformity remains unverified. Review the missing checks below.</p>
                        <?php
                    }

                    foreach ($groups as $field => $label)
                    {
                        if ( empty($report[$field]) )
                        {

                            continue;
                        }

                        ?>
                        <h3><?= h($label) ?> (<?= count($report[$field]) ?>)</h3>
                        <ol>
                            <?php
                            foreach ($report[$field] as $entry)
                            {
                                ?>
                                <li><bdi><?= h( (string) $entry ) ?></bdi></li>
                                <?php
                            }

                            ?>
                        </ol>
                        <?php
                    }

                    if ($report["diagnostic_limit_reached"])
                    {
                        ?>
                        <p>Diagnostic limit reached. Correct the first errors and check again.</p>
                        <?php
                    }

                    ?>
                    <a
                        class="download"
                        href="data:application/json;base64,<?= base64_encode($json) ?>"
                        download="egf-report.json"
                    >Download JSON report</a>
                </section>
                <?php
            }

            ?>
            <form method="post" enctype="multipart/form-data">
                <label for="egf_file">Package to check</label>
                <input
                    type="file"
                    name="egf_file"
                    id="egf_file"
                    accept=".egf"
                    aria-describedby="upload"
                    required
                >
                <small id="upload">
                    One .egf file up to 100 MiB, subject to server limits.
                    The application does not retain the upload.
                </small>

                <label for="validation_mode">Validation mode</label>
                <select id="validation_mode" name="validation_mode" aria-describedby="mode">
                    <?php
                    foreach ($modes as $value => $label)
                    {
                        ?>
                        <option value="<?= h($value) ?>"<?= $requestedMode === $value ? " selected" : "" ?>>
                            <?= h($label) ?>
                        </option>
                        <?php
                    }

                    ?>
                </select>
                <small id="mode"><?= h($modeDescription) ?></small>

                <button type="submit">Check package</button>
            </form>

            <details>
                <summary>Configuration and limitations</summary>
                <ul>
                    <?php
                    foreach ($capabilities as $extension => $on)
                    {
                        ?>
                        <li><?= h($extension) ?> · <?= $on ? "available" : "unavailable" ?></li>
                        <?php
                    }

                    ?>
                </ul>
                <p>
                    Extended mode requires ZIP, SimpleXML and zlib.
                    JPEG, WAV, MPEG audio, OGG, MP4 and WebM decoding requires FFprobe and FFmpeg.
                    Their availability is checked on demand.
                </p>
            </details>
        </main>
    </body>
</html>
