<?php

declare(strict_types=1);

/**
 * EGF 1.0 / 1.1 package validator.
 * Derived from EGF Station validation code under its MIT license.
 * See README.md and LICENSE.md for attribution.
 */

const MAX_CONTAINER_XML_BYTES = 1024 * 1024; // 1 MB (original value)
const MAX_CORE_XML_BYTES      = 10 * 1024 * 1024; // 10 MB (original value)

require_once __DIR__ . "/advanced_egf_checks.php";
require_once __DIR__ . "/egf_compat.php";
require_once __DIR__ . "/egf_xml_profile.php";

/** Format a diagnostic with the corresponding package values. */

function t(string $key, array $params = []): string
{
    static $messages = [
        "congratulations_scene_antepenultimate" => "The Congratulations scene must be the third-to-last scene in the sequence.",
        "container_missing_or_too_large"        => "META-INF/container.xml is missing or too large.",
        "container_not_valid"                   => "META-INF/container.xml is not a valid EGF container.",
        "container_one_rootfile"                => "The container must contain exactly one rootfile element.",
        "container_one_rootfiles"               => "The container must contain exactly one rootfiles element.",
        "container_version_required"            => "The container element must have version=\"1.0\".",
        "core_missing_or_too_large"             => "The EGF core file is missing or too large.",
        "core_must_have_egf_root"               => "The EGF core file must have an <egf> root element.",
        "core_version_required"                 => "The EGF core file must declare a version attribute.",
        "cover_must_be_png_or_jpeg"             => "The egf_cover element must use image/png or image/jpeg.",
        "credits_scene_last"                    => "The Credits scene must be the last scene in the sequence.",
        "egf_package_incomplete"                => "The EGF package is incomplete.",
        "egf_version_format"                    => "The EGF version must use the major.minor format, for example 1.0 or 1.1.",
        "egf_version_not_supported"             => "This EGF version is not yet supported by this archive.",
        "game_over_scene_penultimate"           => "The Game Over scene must be the second-to-last scene in the sequence.",
        "manifest_children_item_only"           => "All children of manifest must be item elements.",
        "manifest_custom_x_roles_not_allowed"   => "Custom roles starting with x- are not allowed in a compliant EGF 1.1 package.",
        "manifest_duplicate_id"                 => "Manifest item IDs must be unique. Duplicate ID: {id}.",
        "manifest_item_empty_href"              => "The manifest item \"{id}\" has an empty href.",
        "manifest_item_id_required"             => "Each manifest item must have an id attribute.",
        "manifest_item_invalid_href"            => "The manifest item \"{id}\" has an invalid href.",
        "manifest_item_media_type_required"     => "The manifest item \"{id}\" with an href must have a media-type attribute.",
        "manifest_item_missing_resource"        => "The manifest item \"{id}\" references a missing resource: {path}.",
        "manifest_item_role_required"           => "Each manifest item must have a role attribute.",
        "manifest_missing"                      => "The manifest element is missing.",
        "manifest_role_exactly_once"            => "The manifest must contain exactly one item with role=\"{role}\".",
        "max_wrong_answers_positive_integer"    => "The max_wrong_answers element must have a positive integer value.",
        "metadata_language_required"            => "The metadata must contain a non-empty dc:language element.",
        "metadata_missing"                      => "The metadata element is missing.",
        "metadata_modified_required"            => "The metadata must contain meta property=\"dcterms:modified\".",
        "metadata_modified_utc"                 => "The dcterms:modified value must be a UTC dateTime, for example 2025-11-12T10:00:00Z.",
        "metadata_title_required"               => "The metadata must contain a non-empty dc:title element.",
        "mimetype_invalid_content"              => "The mimetype file must contain exactly: application/egf+zip.",
        "mimetype_invalid_size"                 => "The mimetype file has an invalid size.",
        "mimetype_missing"                      => "The mimetype file is missing.",
        "mimetype_must_be_first"                => "The mimetype file must be the first file in the archive.",
        "mimetype_must_not_be_compressed"       => "The mimetype file must not be compressed.",
        "not_valid_zip_archive"                 => "The file is not a valid ZIP archive.",
        "rootfile_id_required"                  => "The rootfile id attribute is required.",
        "rootfile_path_invalid"                 => "The rootfile full-path attribute is invalid.",
        "scene_ref_required"                    => "Each scene must have a ref attribute.",
        "sequence_children_scene_only"          => "All children of sequence must be scene elements.",
        "sequence_duplicate_ref"                => "Each scene ref must be unique in the sequence for EGF 1.1. Duplicate ref: {ref}.",
        "sequence_minimum_scenes"               => "The sequence must contain at least the Game Title, Congratulations, Game Over, and Credits scenes.",
        "sequence_missing"                      => "The sequence element is missing.",
        "sequence_unknown_manifest_item"        => "The sequence references an unknown manifest item: {ref}.",
        "setting_ref_required"                  => "Each setting must have a ref attribute.",
        "settings_children_setting_only"        => "All children of settings must be setting elements.",
        "settings_max_wrong_answers_once"       => "The settings must contain exactly one setting for max_wrong_answers.",
        "settings_missing"                      => "The settings element is missing.",
        "settings_unknown_manifest_item"        => "The settings reference an unknown manifest item: {ref}.",
        "title_scene_first"                     => "The Game Title scene must be the first scene in the sequence.",
        "uploaded_file_cannot_be_read"          => "The uploaded file cannot be read.",
        "ziparchive_extension_unavailable"      => "The PHP ZipArchive extension is not available.",
    ];

    $message = $messages[$key] ?? $key;

    foreach ($params as $name => $value)
    {
        $message = str_replace("{" . $name . "}", (string) $value, $message);
    }

    return $message;
}

// Shared EGF package parsing helpers.

/**
 * Resolve a path inside the ZIP without altering the actual characters of its
 * components. XML values are NOT trimmed: `image.png ` and `image.png` differ.
 * Empty components (//), backslashes and root escapes are rejected.
 */

function normalizeZipInternalPath(string $path): ?string
{
    if (
        $path === "" ||
        str_contains($path, "\0") ||
        str_contains($path, "\\") ||
        str_starts_with($path, "/") ||
        preg_match("~^[A-Za-z][A-Za-z0-9+.-]*:~D", $path) ||
        preg_match("/[\\x00-\\x1f\\x7f]/", $path)
    )
    {

        return null;
    }

    $parts = [];

    foreach (explode("/", $path) as $segment)
    {
        if ($segment === "")
        {
            // No silent collapse of duplicate/trailing slashes.

            return null;
        }

        if ($segment === ".")
        {

            continue;
        }

        if ($segment === "..")
        {
            if ($parts === [])
            {

                return null;
            }

            array_pop($parts);

            continue;
        }

        $parts[] = $segment;
    }

    return $parts === [] ? null : implode("/", $parts);
}

function getZipEntryContents(ZipArchive $zip, string $entryName, int $maxBytes): ?string
{
    $index = $zip->locateName($entryName);

    if ($index === false)
    {

        return null;
    }

    $stat = $zip->statIndex($index);

    if (!is_array($stat) || (int) ($stat["size"] ?? 0) > $maxBytes)
    {

        return null;
    }

    $contents = $zip->getFromIndex($index);

    return is_string($contents) && strlen($contents) === (int) $stat["size"] ? $contents : null;
}

function normalizeMetadataValue(string $value): string
{

    return preg_replace( "/\\s+/", " ", trim($value) ) ?? trim($value);
}

function resolveZipRelativePath(string $baseFilePath, string $href): ?string
{
    // A relative href can use ../ to refer to an existing parent directory.
    // Never transform the filename itself or silently ignore a trailing space.

    if ( $href === "" || preg_match("~^(?:/|[A-Za-z][A-Za-z0-9+.-]*:)~", $href) )
    {

        return null;
    }

    $baseDirectory = dirname($baseFilePath);
    $baseDirectory = $baseDirectory === "." ? "" : $baseDirectory;

    return normalizeZipInternalPath( ($baseDirectory !== "" ? $baseDirectory . "/" : "") . $href );
}

/** The first physical local ZIP record (not merely the central directory order). */

function egfFirstLocalHeaderIssue(string $archiveFile): string|EgfLimit|null
{
    $stream = @fopen($archiveFile, "rb");

    if ($stream === false)
    {

        return new EgfLimit(
            "Verification unavailable: cannot inspect the ZIP local header.",
            "egf_validator",
        );
    }

    try
    {
        $header = fread($stream, 30);

        if (!is_string($header) || strlen($header) !== 30 || substr($header, 0, 4) !== "PK\x03\x04")
        {

            return "The first physical ZIP record must be the mimetype local file header.";
        }

        $method = unpack( "v", substr($header, 8, 2) )[1];
        $length = unpack( "v", substr($header, 26, 2) )[1];
        $name   = $length > 0 ? fread($stream, $length) : "";

        if ($name !== "mimetype")
        {

            return "The first physical ZIP entry must be the mimetype file.";
        }

        if ($method !== 0)
        {

            return "The mimetype local ZIP header must use STORED (no compression).";
        }

        return null;
    }

    finally
    {
        fclose($stream);
    }
}

/**
 * Supplemental local/central consistency verification for ordinary (non-ZIP64)
 * archives, even when the native ZIP extension is available. ZIP64 remains
 * supported by ZipArchive: the compatibility reader cannot inspect it and we
 * must not reject an otherwise valid archive merely for that reason.
 */

function egfClassicZipHeaderIssue(string $archiveFile): ?string
{
    $reader = new EgfCompatZipReader();

    try
    {
        if ( $reader->open($archiveFile) )
        {

            return null;
        }

        return $reader->headerConflict;
    }

    finally
    {
        $reader->close();
    }
}

function egfReadResourceOrIssue(
    ZipArchive $zip,
    string $entry,
    int $maxBytes,
    string $description,
    array &$errors,
): ?string
{
    $stat = $zip->statName($entry);

    if ( !is_array($stat) )
    {
        egfIssue($errors, $description . " is missing: " . $entry);

        return null;
    }

    if ( ($stat["size"] ?? -1) > $maxBytes )
    {
        egfIssue(
            $errors,
            new EgfLimit(
                "Safety policy: " .
                    $description .
                    " exceeds the " .
                    $maxBytes .
                    "-byte inspection limit: " .
                    $entry,
                "policy",
            ),
        );

        return null;
    }

    $value = getZipEntryContents($zip, $entry, $maxBytes);

    if ($value === null)
    {
        egfIssue( $errors, new EgfLimit($description . " cannot be read: " . $entry, "zip_read") );
    }

    return $value;
}

/**
 * EGF §8.2: xsd:dateTime with an explicitly UTC offset.
 * XML Schema 1.0 allows 24:00:00 (and 24:00:00.0), which denotes
 * midnight of the following day; values such as 24:00:01 are invalid.
 */

function isValidUtcDateTime(string $value): bool
{
    $value = trim($value);

    if (
        !preg_match(
            "/^-?([0-9]{4}|[1-9][0-9]{4,})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\\.([0-9]+))?(?:Z|[+-]00:00)$/D",
            $value,
            $matches,
        )
    )
    {

        return false;
    }

    if ($matches[1] === "0000")
    {

        return false;
    }

    // Gregorian month lengths repeat every 400 years, including long years.

    $year     = 400 + ( (int) substr($matches[1], -4) % 400 );
    $month    = (int) $matches[2];
    $day      = (int) $matches[3];
    $hour     = (int) $matches[4];
    $minute   = (int) $matches[5];
    $second   = (int) $matches[6];
    $fraction = $matches[7] ?? "";

    if (!checkdate($month, $day, $year) || $minute > 59 || $second > 59)
    {

        return false;
    }

    if ($hour === 24)
    {

        return $minute === 0 &&
            $second === 0 &&
            ( $fraction === "" || strspn($fraction, "0") === strlen($fraction) );
    }

    return $hour <= 23;
}

/** Locate actual declaration markup, ignoring comments, PIs and CDATA. */

function egfXmlContainsDtd(string $xml, ?int &$offset = null): bool
{
    // Only inspect actual markup. A literal "<!DOCTYPE" in an XML comment,
    // CDATA section or processing instruction is not a DTD declaration.

    $length   = strlen($xml);
    $position = 0;

    while ( ( $start = strpos($xml, "<", $position) ) !== false )
    {
        if (substr($xml, $start, 4) === "<!--")
        {
            $end = strpos($xml, "-->", $start + 4);

            if ($end === false)
            {
                // The XML parser rejects the comment.

                return false;
            }

            $position = $end + 3;

            continue;
        }

        if (substr($xml, $start, 9) === "<![CDATA[")
        {
            $end = strpos($xml, "]]>", $start + 9);

            if ($end === false)
            {

                return false;
            }

            $position = $end + 3;

            continue;
        }

        if (substr($xml, $start, 2) === "<?")
        {
            $end = strpos($xml, "?>", $start + 2);

            if ($end === false)
            {

                return false;
            }

            $position = $end + 2;

            continue;
        }

        if (preg_match("/\\G<!\\s*(?:DOCTYPE|ENTITY)\\b/i", $xml, $match, 0, $start) === 1)
        {
            $offset = $start;

            return true;
        }

        // Skip an ordinary tag, respecting quoted attribute values.

        $quote    = "";
        $position = $start + 1;

        for (; $position < $length; $position++)
        {
            $ch = $xml[$position];

            if ($quote !== "")
            {
                if ($ch === $quote)
                {
                    $quote = "";
                }
            }

            elseif ($ch === "\"" || $ch === "'")
            {
                $quote = $ch;
            }

            elseif ($ch === ">")
            {
                $position++;

                break;
            }
        }
    }

    return false;
}

/** Detect explicit legacy XML encodings before applying the version-specific text rule. */

function egfXmlEncoding(string $xml): string
{
    foreach (
        [
            "\x00\x00\xfe\xff" => "UTF-32BE",
            "\xff\xfe\x00\x00" => "UTF-32LE",
            "\xfe\xff"         => "UTF-16BE",
            "\xff\xfe"         => "UTF-16LE",
        ]
        as $bom => $encoding
    )
    {
        if ( str_starts_with($xml, $bom) )
        {

            return $encoding;
        }
    }

    if (
        preg_match(
            "/^(?:\\xEF\\xBB\\xBF)?<\\?xml\\s+[^?]*?\\sencoding\\s*=\\s*([\"'])([A-Za-z][A-Za-z0-9._-]*)\\1/i",
            $xml,
            $decl,
        )
    )
    {

        return strtoupper($decl[2]);
    }

    return "UTF-8";
}

function egfPrepareXml(
    string $xml,
    bool $requireUtf8,
    string|EgfLimit|null &$problem,
    bool $native = false,
): ?string
{
    $problem  = null;
    $encoding = egfXmlEncoding($xml);

    if ($encoding !== "UTF-8")
    {
        if ($requireUtf8)
        {
            $problem = "EGF 1.1 requires UTF-8 XML.";

            return null;
        }

        // Decode before examining markup. Only pass known encodings to iconv.

        if (
            !function_exists("iconv") ||
            !preg_match(
                "/^(?:UTF-(?:16|32)(?:LE|BE)|ISO-8859-[0-9]+|WINDOWS-125[0-8]|US-ASCII)$/D",
                $encoding,
            )
        )
        {
            $problem = new EgfLimit(
                "Verification unavailable: unsupported XML encoding " . $encoding . ".",
                "egf_validator",
            );

            return null;
        }

        $decoded = @iconv($encoding, "UTF-8", $xml);

        if ( !is_string($decoded) )
        {
            $problem = "Invalid XML byte sequence for " . $encoding . ".";

            return null;
        }

        if (
            preg_match(
                "/^(?:\\xEF\\xBB\\xBF)?<\\?xml\\s+[^?]*?\\sencoding\\s*=\\s*([\"'])([^\"']+)\\1/i",
                $decoded,
                $decl,
            ) &&
            !in_array(strtoupper($decl[2]), [$encoding, preg_replace("/(?:LE|BE)$/", "", $encoding)], true)
        )
        {
            $problem = "XML encoding declaration disagrees with the byte-order mark.";

            return null;
        }

        $xml = preg_replace_callback(
            "/^((?:\\xEF\\xBB\\xBF)?<\\?xml\\s+[^?]*?\\sencoding\\s*=\\s*)([\"'])([^\"']+)\\2/i",
            static fn(array $m): string => $m[1] . "\"UTF-8\"",
            $decoded,
            1,
        );
    }

    if ( preg_match("//u", $xml) !== 1 || str_contains($xml, "\0") )
    {
        $problem = "Invalid XML character encoding.";

        return null;
    }

    return egfXmlProfile($xml, $native, $problem);
}

function egfParsePackageXml(
    string $bytes,
    string $path,
    bool $requireUtf8,
    array &$errors,
): SimpleXMLElement|false
{
    $problem = null;
    $xml     = egfPrepareXml($bytes, $requireUtf8, $problem, true);

    if ($xml === null)
    {
        egfIssue( $errors, egfContext($problem, $path) );

        return false;
    }

    libxml_clear_errors();
    $options = LIBXML_NONET | LIBXML_NOCDATA;

    if ( defined("LIBXML_NO_XXE") )
    {
        $options |= LIBXML_NO_XXE;
    }

    $parsed    = simplexml_load_string($xml, "SimpleXMLElement", $options);
    $xmlErrors = false;

    foreach (libxml_get_errors() as $error)
    {
        if ($error->level >= LIBXML_ERR_ERROR)
        {
            $reason = trim($error->message);
            $limit  =
                stripos($reason, "excessive depth") !== false || stripos($reason, "resource limit") !== false;
            $detail =
                $path .
                " line " .
                $error->line .
                ($error->column > 0 ? ", column " . $error->column : "") .
                ": " .
                $reason;
            egfIssue($errors, $limit ? new EgfLimit($detail, "xml_limit") : $detail);
            $xmlErrors = true;
        }
    }

    libxml_clear_errors();

    if ($xmlErrors)
    {

        return false;
    }

    if ($parsed === false)
    {
        egfIssue($errors, $path . ": malformed XML.");
    }

    return $parsed;
}

function loadSafeXml(string $xml): SimpleXMLElement|false
{
    $issues     = [];
    $oldSetting = libxml_use_internal_errors(true);

    try
    {

        return egfParsePackageXml($xml, "XML", true, $issues);
    }

    finally
    {
        libxml_clear_errors();
        libxml_use_internal_errors($oldSetting);
    }
}

function isSupportedEgfVersion(string $version): bool
{

    return in_array($version, ["1.0", "1.1"], true);
}

/** Positive decimal integer without integer conversion/overflow; leading zeros are permitted. */

function egfIsPositiveIntegerLiteral(string $value): bool
{

    return preg_match("/^[0-9]+$/D", $value) === 1 && strspn($value, "0") < strlen($value);
}

function egfNativeExtensionsAvailable(): bool
{

    return class_exists("ZipArchive") &&
        function_exists("simplexml_load_string") &&
        function_exists("inflate_init");
}

/**
 * Keep old mode identifiers as input aliases for integrations with earlier releases.
 * The interface and reports always use the English identifiers.
 */

function egfNormalizeMode(string $mode): string
{

    return match ($mode)
    {
        "etendu"     => "extended",
        "non_etendu" => "limited",
        default      => $mode,
    };
}

/**
 * $mode: auto (native if possible), extended (require native extensions),
 *        limited (always use the limited compatibility inspection).
 */

function validateEgfPackage(string $path, string $mode = "auto"): array
{
    $mode = egfNormalizeMode($mode);

    if ( !in_array($mode, ["auto", "extended", "limited"], true) )
    {
        throw new InvalidArgumentException("Unknown EGF validation mode.");
    }

    if ( $mode === "limited" || ( $mode === "auto" && !egfNativeExtensionsAvailable() ) )
    {

        return egfValidateCompat($path);
    }

    if ( !egfNativeExtensionsAvailable() )
    {

        return egfReport(
            [
                new EgfLimit(
                    "Verification unavailable: extended mode requires PHP ZIP, SimpleXML and zlib.",
                    "prerequisite",
                ),
            ],
            ["mode" => "extended"],
        );
    }

    $errors = [];

    if ( !is_file($path) || !is_readable($path) )
    {

        return egfReport(
            [new EgfLimit("Verification unavailable: " . t("uploaded_file_cannot_be_read"), "prerequisite")],
            ["mode" => "extended"],
        );
    }

    $zip = new ZipArchive();

    $opened = @$zip->open($path);

    if ( $opened !== true && !in_array($opened, [ZipArchive::ER_NOZIP, ZipArchive::ER_INCONS], true) )
    {

        return egfReport(
            [new EgfLimit("Cannot open ZIP (libzip " . (int) $opened . ").", "zip_open")],
            ["mode" => "extended"],
        );
    }

    if ($opened !== true)
    {

        return egfReport([t("not_valid_zip_archive")], ["mode" => "extended"]);
    }

    $previousXmlErrorSetting = libxml_use_internal_errors(true);

    try
    {
        // Reject dangerous ZIP structures before parsing any XML.

        $safetyErrors = validateEgfArchiveSafety($zip);

        if ($safetyErrors !== [])
        {

            return egfReport($safetyErrors, ["mode" => "extended"]);
        }

        // Validate all compressed streams and ZIP CRCs, not just their headers.

        egfCheckArchiveIntegrity($zip, $errors);
        $localConsistencyIssue = egfClassicZipHeaderIssue($path);

        if ($localConsistencyIssue !== null)
        {
            egfIssue($errors, $localConsistencyIssue);
        }

        if ($errors !== [])
        {

            return egfReport($errors, ["mode" => "extended"]);
        }

        $physicalHeaderIssue = egfFirstLocalHeaderIssue($path);

        if ($physicalHeaderIssue !== null)
        {
            egfIssue($errors, $physicalHeaderIssue);
        }

        /*
         * 1. ZIP + mimetype
         */

        if ($zip->numFiles < 3)
        {
            $errors[] = t("egf_package_incomplete");
        }

        $mimetypeStat = $zip->statName("mimetype");

        if ( !is_array($mimetypeStat) )
        {
            $errors[] = t("mimetype_missing");
        }

        else
        {
            if (
                isset($mimetypeStat["comp_method"]) &&
                defined("ZipArchive::CM_STORE") &&
                (int) $mimetypeStat["comp_method"] !== ZipArchive::CM_STORE
            )
            {
                $errors[] = t("mimetype_must_not_be_compressed");
            }

            if ( (int) ($mimetypeStat["size"] ?? 0) !== strlen("application/egf+zip") )
            {
                $errors[] = t("mimetype_invalid_size");
            }
        }

        $mimetype = getZipEntryContents($zip, "mimetype", 128);

        if ($mimetype !== "application/egf+zip")
        {
            $errors[] = t("mimetype_invalid_content");
        }

        /*
         * 2. META-INF/container.xml
         */

        $containerXml = egfReadResourceOrIssue(
            $zip,
            "META-INF/container.xml",
            MAX_CONTAINER_XML_BYTES,
            "Container XML",
            $errors,
        );

        if ($containerXml === null)
        {

            return egfReport($errors, ["mode" => "extended"]);
        }

        $container = egfParsePackageXml($containerXml, "META-INF/container.xml", false, $errors);

        if ($container === false)
        {

            return egfReport($errors, ["mode" => "extended"]);
        }

        if ( $container->getName() !== "container" || !egfElementHasNoNamespace($container) )
        {
            egfIssue( $errors, t("container_not_valid") );

            return egfReport($errors, ["mode" => "extended"]);
        }

        egfApplyRules($container, "container", "META-INF/container.xml", $errors);

        if ( (string) $container["version"] !== "1.0" )
        {
            $errors[] = t("container_version_required");
        }

        $rootGroups = $container->xpath("./rootfiles") ?: [];
        $rootFiles  = $container->xpath("./rootfiles/rootfile") ?: [];

        if (count($rootGroups) !== 1)
        {
            $errors[] = t("container_one_rootfiles");
        }

        if (count($rootFiles) !== 1)
        {
            $errors[] = t("container_one_rootfile");

            return egfReport($errors, ["mode" => "extended"]);
        }

        $rootfile = $rootFiles[0];
        $corePath = normalizeZipInternalPath( (string) $rootfile["full-path"] );

        if ($corePath === null)
        {
            $errors[] = t("rootfile_path_invalid");

            return egfReport($errors, ["mode" => "extended"]);
        }

        if (trim( (string) $rootfile["id"] ) === "")
        {
            $errors[] = t("rootfile_id_required");
        }

        /*
         * 3. EGF core file
         */

        $coreXml = egfReadResourceOrIssue($zip, $corePath, MAX_CORE_XML_BYTES, "EGF core XML", $errors);

        if ($coreXml === null)
        {

            return egfReport($errors, ["mode" => "extended"]);
        }

        $egf = egfParsePackageXml($coreXml, $corePath, false, $errors);

        if ($egf === false)
        {

            return egfReport($errors, ["mode" => "extended"]);
        }

        if ( $egf->getName() !== "egf" || !egfElementHasNoNamespace($egf) )
        {
            egfIssue( $errors, t("core_must_have_egf_root") );

            return egfReport($errors, ["mode" => "extended"]);
        }

        $egfVersion = (string) $egf["version"];

        if (
            $egfVersion === "1.1" &&
            (egfXmlEncoding($containerXml) !== "UTF-8" || egfXmlEncoding($coreXml) !== "UTF-8")
        )
        {
            $errors[] = "EGF 1.1 §4 requires UTF-8 in the container and core XML.";
        }

        if ($egfVersion === "")
        {
            $errors[] = t("core_version_required");

            return egfReport($errors, [
                "mode"    => "extended",
                "version" => $egfVersion
            ]);
        }

        elseif ( !preg_match("/^\\d+\\.\\d+$/D", $egfVersion) )
        {
            $errors[] = t("egf_version_format");

            return egfReport($errors, [
                "mode"    => "extended",
                "version" => $egfVersion
            ]);
        }

        elseif ( !isSupportedEgfVersion($egfVersion) )
        {
            $errors[] = new EgfLimit(
                "Verification unavailable: EGF version " .
                    $egfVersion .
                    " is outside the implemented EGF 1.0/1.1 conformance profiles.",
                "egf_validator",
            );

            return egfReport($errors, [
                "mode"    => "extended",
                "version" => $egfVersion
            ]);
        }

        /*
         * 4. Metadata
         */

        // Unprefixed XPath names match only elements in the empty namespace.

        $metadata    = $egf->xpath("./metadata")[0] ?? null;
        $title       = "";
        $language    = "";
        $description = "";

        if ($metadata === null)
        {
            $errors[] = t("metadata_missing");
        }

        else
        {
            $dc          = $metadata->children("http://purl.org/dc/elements/1.1/");
            $title       = normalizeMetadataValue( (string) $dc->title );
            $language    = normalizeMetadataValue( (string) $dc->language );
            $description = normalizeMetadataValue( (string) $dc->description );

            if ($title === "")
            {
                $errors[] = t("metadata_title_required");
            }

            if ($language === "")
            {
                $errors[] = t("metadata_language_required");
            }

            $dates    = $metadata->xpath("./meta[@property=\"dcterms:modified\"]") ?: [];
            $modified = normalizeMetadataValue( (string) ($dates[0] ?? "") );

            if ($modified === "")
            {
                $errors[] = t("metadata_modified_required");
            }

            elseif ( !isValidUtcDateTime($modified) )
            {
                $errors[] = t("metadata_modified_utc");
            }
        }

        /*
         * 5. Manifest
         */

        $manifest = $egf->xpath("./manifest")[0] ?? null;

        if ($manifest === null)
        {
            $errors[] = t("manifest_missing");

            return egfReport($errors, ["mode" => "extended"]);
        }

        $manifestIds = [];
        $roleCounts  = [];
        $roleToIds   = [];

        foreach (egfAllXmlChildren($manifest) as $child)
        {
            if ( $child->getName() !== "item" || !egfElementHasNoNamespace($child) )
            {
                $errors[] = t("manifest_children_item_only");

                continue;
            }

            $id   = (string) $child["id"];
            $role = (string) $child["role"];

            if (trim($id) === "")
            {
                $errors[] = t("manifest_item_id_required");

                continue;
            }

            if (trim($role) === "")
            {
                $errors[] = t("manifest_item_role_required");
            }

            if ( isset($manifestIds[$id]) )
            {
                $errors[] = t("manifest_duplicate_id", ["id" => $id]);
            }

            $manifestIds[$id] = true;

            if ($role !== "")
            {
                $roleCounts[$role]  = ($roleCounts[$role] ?? 0) + 1;
                $roleToIds[$role][] = $id;
            }

            if ( str_starts_with($role, "x-") )
            {
                $errors[] =
                    $egfVersion === "1.1"
                        ? t("manifest_custom_x_roles_not_allowed")
                        : "Unknown EGF 1.0 role: " . $role;
            }

            if ( isset($child["href"]) )
            {
                $href      = (string) $child["href"];
                $mediaType = (string) $child["media-type"];

                if ($href === "")
                {
                    $errors[] = t("manifest_item_empty_href", ["id" => $id]);
                }

                else
                {
                    $resolvedPath = resolveZipRelativePath($corePath, $href);

                    if ($resolvedPath === null)
                    {
                        $errors[] = t("manifest_item_invalid_href", ["id" => $id]);
                    }

                    elseif ($zip->locateName($resolvedPath) === false)
                    {
                        $errors[] = t("manifest_item_missing_resource", [
                            "id"   => $id,
                            "path" => $resolvedPath,
                        ]);
                    }
                }

                if ($mediaType === "")
                {
                    $errors[] = t("manifest_item_media_type_required", ["id" => $id]);
                }
            }

            if ($role === "egf_cover")
            {
                $coverMediaType = (string) $child["media-type"];

                if ( !in_array($coverMediaType, ["image/png", "image/jpeg"], true) )
                {
                    $errors[] = t("cover_must_be_png_or_jpeg");
                }
            }

            if ($role === "max_wrong_answers")
            {
                $value = (string) $child["value"];

                if ( !egfIsPositiveIntegerLiteral($value) )
                {
                    $errors[] = t("max_wrong_answers_positive_integer");
                }
            }
        }

        $requiredRoles = [
            "game_title_simple",
            "congratulations_simple",
            "game_over_simple",
            "credits_simple",
            "max_wrong_answers",
        ];

        foreach ($requiredRoles as $role)
        {
            if ( ($roleCounts[$role] ?? 0) !== 1 )
            {
                $errors[] = t("manifest_role_exactly_once", ["role" => $role]);
            }
        }

        /*
         * 6. Sequence
         */

        $sequence = $egf->xpath("./sequence")[0] ?? null;

        if ($sequence === null)
        {
            $errors[] = t("sequence_missing");

            return egfReport($errors, ["mode" => "extended"]);
        }

        $sequenceRefs = $seenRefs = [];

        foreach (egfAllXmlChildren($sequence) as $child)
        {
            if ( $child->getName() !== "scene" || !egfElementHasNoNamespace($child) )
            {
                $errors[] = t("sequence_children_scene_only");

                continue;
            }

            $ref = (string) $child["ref"];

            if (trim($ref) === "")
            {
                $errors[] = t("scene_ref_required");

                continue;
            }

            if ( !isset($manifestIds[$ref]) )
            {
                $errors[] = t("sequence_unknown_manifest_item", ["ref" => $ref]);
            }

            if ( $egfVersion === "1.1" && isset($seenRefs[$ref]) )
            {
                $errors[] = t("sequence_duplicate_ref", ["ref" => $ref]);
            }

            $seenRefs[$ref] = true;
            $sequenceRefs[] = $ref;
        }

        if (count($sequenceRefs) < 4)
        {
            $errors[] = t("sequence_minimum_scenes");
        }

        else
        {
            $titleId           = $roleToIds["game_title_simple"][0] ?? null;
            $congratulationsId = $roleToIds["congratulations_simple"][0] ?? null;
            $gameOverId        = $roleToIds["game_over_simple"][0] ?? null;
            $creditsId         = $roleToIds["credits_simple"][0] ?? null;

            if ($titleId !== null && $sequenceRefs[0] !== $titleId)
            {
                $errors[] = t("title_scene_first");
            }

            $lastIndex = count($sequenceRefs) - 1;

            if ($creditsId !== null && $sequenceRefs[$lastIndex] !== $creditsId)
            {
                $errors[] = t("credits_scene_last");
            }

            if ($gameOverId !== null && $sequenceRefs[$lastIndex - 1] !== $gameOverId)
            {
                $errors[] = t("game_over_scene_penultimate");
            }

            if ($congratulationsId !== null && $sequenceRefs[$lastIndex - 2] !== $congratulationsId)
            {
                $errors[] = t("congratulations_scene_antepenultimate");
            }
        }

        /*
         * 7. Settings
         */

        $settings = $egf->xpath("./settings")[0] ?? null;

        if ($settings === null)
        {
            $errors[] = t("settings_missing");
        }

        else
        {
            $maxWrongAnswersId           = $roleToIds["max_wrong_answers"][0] ?? null;
            $maxWrongAnswersSettingCount = 0;

            foreach (egfAllXmlChildren($settings) as $child)
            {
                if ( $child->getName() !== "setting" || !egfElementHasNoNamespace($child) )
                {
                    $errors[] = t("settings_children_setting_only");

                    continue;
                }

                $ref = (string) $child["ref"];

                if (trim($ref) === "")
                {
                    $errors[] = t("setting_ref_required");

                    continue;
                }

                if ( !isset($manifestIds[$ref]) )
                {
                    $errors[] = t("settings_unknown_manifest_item", ["ref" => $ref]);
                }

                if ($maxWrongAnswersId !== null && $ref === $maxWrongAnswersId)
                {
                    $maxWrongAnswersSettingCount++;
                }
            }

            if ($maxWrongAnswersSettingCount !== 1)
            {
                $errors[] = t("settings_max_wrong_answers_once");
            }
        }

        // Deep inspection of roles, Scene XML, nested references and resource signatures.

        $review = new EgfReview();
        $errors = array_merge(
            $errors,
            validateEgfAdvancedChecks($zip, $egf, $corePath, $egfVersion, $sequenceRefs, $container, $review),
        );

        $coverPath = null;

        foreach ($manifest->xpath("./item") ?: [] as $item)
        {
            if ( (string) $item["role"] === "egf_cover" )
            {
                $candidate = resolveZipRelativePath($corePath, (string) $item["href"]);

                if ($candidate !== null && $zip->locateName($candidate) !== false)
                {
                    $coverPath = $candidate;
                }

                break;
            }
        }

        return $review->finish(
            egfReport($errors, [
                "version"  => $egfVersion,
                "metadata" => [
                    "title"       => $title,
                    "language"    => $language,
                    "description" => $description,
                    "cover_path"  => $coverPath,
                ],
                "stats"    => [
                    "scenes"      => count($sequenceRefs),
                    "zip_entries" => $zip->numFiles
                ],
                "mode"     => "extended",
            ]),
        );
    }

    finally
    {
        libxml_clear_errors();
        libxml_use_internal_errors($previousXmlErrorSetting);
        $zip->close();
    }
}
