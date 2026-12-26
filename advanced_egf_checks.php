<?php

declare(strict_types=1);

/**
 * Strict EGF 1.0 / 1.1 package checks, building on egf_validator.php.
 * References: https://www.egf-format.org/specifications/1.0/
 *             https://www.egf-format.org/specifications/1.1.1/
 *
 * These checks validate the package, NOT a browser reader implementation.
 * The limits below are server safety policy, not normative EGF limits.
 */

require_once __DIR__ . "/egf_deep_checks.php";
require_once __DIR__ . "/egf_media_checks.php";

const MAX_EGF_ARCHIVE_ENTRIES    = 3000;
const MAX_EGF_UNCOMPRESSED_BYTES = 512 * 1024 * 1024;
const MAX_EGF_RESOURCE_BYTES     = 256 * 1024 * 1024;
const MAX_EGF_SCENE_XML_BYTES    = 4 * 1024 * 1024;
const MAX_EGF_TEXT_BYTES         = 8 * 1024 * 1024;
const MAX_EGF_CHECK_ERRORS       = 200;

require_once __DIR__ . "/egf_diagnostics.php";
require_once __DIR__ . "/egf_review.php";

function egfSceneRoles(string $version = "1.1"): array
{
    $v10 = [
        "video_simple",
        "audio_simple",
        "mcq_simple",
        "hangman_simple",
        "game_title_simple",
        "congratulations_simple",
        "game_over_simple",
        "credits_simple",
    ];

    return $version === "1.0"
        ? $v10
        : array_merge($v10, ["text_simple", "image_simple", "question_simple", "true_or_false_simple"]);
}

function egfManifestRoles(string $version): array
{
    $nonScenes = ["max_wrong_answers", "background_audio", "egf_cover"];

    if ($version === "1.1")
    {
        $nonScenes[] = "foreground_audio";
    }

    return array_merge(egfSceneRoles($version), $nonScenes);
}

function egfRoleMimeTypes(string $role): ?array
{
    $images = ["image/png", "image/jpeg"];
    $audio  = ["audio/wav", "audio/ogg", "audio/mpeg"];
    $video  = ["video/mp4", "video/webm"];

    if (
        in_array($role, ["egf_cover", "image_simple"], true) ||
        preg_match(
            "/^(?:hangman_status_0[1-9]|(?:game_title|congratulations|game_over)_image|(?:mcq_)?question_image|good_answer_image|wrong_answer_image[123])$/D",
            $role,
        )
    )
    {

        return $images;
    }

    if (
        in_array($role, ["audio_simple", "background_audio", "foreground_audio"], true) ||
        preg_match(
            "/^(?:(?:game_title|congratulations|game_over)_audio|(?:mcq_)?(?:good|wrong)_answer_feedback_audio|(?:mcq_)?question_audio|good_answer_audio|wrong_answer_audio[123]|wrong_answer_audio)$/D",
            $role,
        )
    )
    {

        return $audio;
    }

    if (
        $role === "video_simple" ||
        preg_match("/^(?:(?:mcq_)?question_video|good_answer_video|wrong_answer_video[123])$/D", $role)
    )
    {

        return $video;
    }

    if (
        $role === "text_simple" ||
        preg_match("/^(?:(?:mcq_)?question_text|good_answer_text|wrong_answer_text[123])$/D", $role)
    )
    {

        return ["text/plain"];
    }

    if (
        in_array(
            $role,
            [
                "mcq_simple",
                "hangman_simple",
                "question_simple",
                "true_or_false_simple",
                "game_title_simple",
                "congratulations_simple",
                "game_over_simple",
                "credits_simple",
            ],
            true,
        )
    )
    {

        return ["application/xml"];
    }

    return null;
}

/** Restrict dangerous archive structures before opening any XML. */

function validateEgfArchiveSafety(ZipArchive $zip): array
{
    $errors = [];

    if ($zip->numFiles > MAX_EGF_ARCHIVE_ENTRIES)
    {
        egfIssue(
            $errors,
            new EgfLimit(
                "Safety policy: too many ZIP entries (max " . MAX_EGF_ARCHIVE_ENTRIES . ").",
                "policy",
            ),
        );

        return $errors;
    }

    $names = [];
    $total = 0;

    for ($i = 0; $i < $zip->numFiles; $i++)
    {
        $name = $zip->getNameIndex($i);
        $stat = $zip->statIndex($i);

        if ( !is_string($name) || !is_array($stat) )
        {
            egfIssue(
                $errors,
                new EgfLimit("Safety policy: unreadable ZIP entry metadata (index " . $i . ").", "policy"),
            );

            continue;
        }

        if (
            $name === "" ||
            str_contains($name, "\0") ||
            str_contains($name, "\\") ||
            str_starts_with($name, "/") ||
            preg_match("~(^|/)\\.\\.(/|$)|^[A-Za-z]:~", $name)
        )
        {
            egfIssue( $errors, new EgfLimit("Safety policy: unsafe ZIP path: " . $name, "policy") );
        }

        $key = strtolower( rtrim($name, "/") );

        if ( isset($names[$key]) )
        {
            egfIssue(
                $errors,
                new EgfLimit("Safety policy: duplicate or case-conflicting ZIP entry: " . $name, "policy"),
            );
        }

        $names[$key] = true;
        $size        = $stat["size"] ?? -1;
        $compressed  = $stat["comp_size"] ?? -1;

        if (!is_int($size) || $size < 0 || $size > MAX_EGF_RESOURCE_BYTES)
        {
            egfIssue(
                $errors,
                new EgfLimit("Safety policy: resource size limit exceeded: " . $name, "policy"),
            );

            continue;
        }

        if ($size > MAX_EGF_UNCOMPRESSED_BYTES - $total)
        {
            egfIssue(
                $errors,
                new EgfLimit("Safety policy: total uncompressed archive size exceeded.", "policy"),
            );

            return $errors;
        }

        $total += $size;

        if (!is_int($compressed) || $compressed < 0)
        {
            egfIssue( $errors, new EgfLimit("Safety policy: unknown compressed size: " . $name, "policy") );
        }

        if (
            isset($stat["comp_method"]) &&
            !in_array( (int) $stat["comp_method"], [ZipArchive::CM_STORE, ZipArchive::CM_DEFLATE], true )
        )
        {
            egfIssue($errors, "EGF §5 permits only STORED or DEFLATE for ZIP entry " . $name . ".");
        }

        if (
            isset($stat["encryption_method"]) &&
            defined("ZipArchive::EM_NONE") &&
            (int) $stat["encryption_method"] !== ZipArchive::EM_NONE
        )
        {
            egfIssue( $errors, new EgfLimit("Safety policy: encrypted ZIP entry: " . $name, "policy") );
        }

        $os         = 0;
        $attributes = 0;

        if (
            method_exists($zip, "getExternalAttributesIndex") &&
            $zip->getExternalAttributesIndex($i, $os, $attributes) &&
            defined("ZipArchive::OPSYS_UNIX") &&
            $os === ZipArchive::OPSYS_UNIX
        )
        {
            if ( ( ($attributes >> 16) & 0170000 ) === 0120000 )
            {
                egfIssue( $errors, new EgfLimit("Safety policy: ZIP symbolic link: " . $name, "policy") );
            }
        }
    }

    return $errors;
}

/** Validate all ZIP contents via streams: detect damaged / truncated data, CRC mismatches. */

function egfCheckArchiveIntegrity(ZipArchive $zip, array &$errors): void
{
    for ($i = 0; $i < $zip->numFiles; $i++)
    {
        $name = $zip->getNameIndex($i);
        $stat = $zip->statIndex($i);

        if ( !is_string($name) || !is_array($stat) || str_ends_with($name, "/") )
        {

            continue;
        }

        $stream = method_exists($zip, "getStreamIndex") ? $zip->getStreamIndex($i) : $zip->getStream($name);

        if ($stream === false)
        {
            egfIssue( $errors, new EgfLimit("Unreadable ZIP resource: " . $name, "zip_read") );

            continue;
        }

        $hash   = hash_init("crc32b");
        $bytes  = 0;
        $failed = false;

        while ( !feof($stream) )
        {
            $chunk = fread($stream, 65536);

            if ($chunk === false)
            {
                $failed = true;

                break;
            }

            if ($chunk === "")
            {
                if ( !feof($stream) )
                {
                    $failed = true;
                }

                break;
            }

            $bytes += strlen($chunk);

            if ( $bytes > MAX_EGF_RESOURCE_BYTES || $bytes > (int) ($stat["size"] ?? 0) )
            {
                $failed = true;

                break;
            }

            hash_update($hash, $chunk);
        }

        fclose($stream);

        if (
            $failed ||
            $bytes !== (int) ($stat["size"] ?? -1) ||
            ( isset($stat["crc"]) &&
                strtolower( hash_final($hash) ) !== strtolower( sprintf("%08x", $stat["crc"]) ) )
        )
        {
            egfIssue($errors, "ZIP entry is damaged or has a CRC/size mismatch: " . $name);
        }
    }
}

/** Validate identifying container structures, without assuming a specific codec. */

function egfMediaHeaderLooksValid(string $mime, string $header): bool
{
    $length = strlen($header);

    return match ($mime)
    {
        "image/png"  => str_starts_with($header, "\x89PNG\r\n\x1a\n"),
        "image/jpeg" => str_starts_with($header, "\xff\xd8\xff"),
        "audio/wav"  => $length >= 12 && substr($header, 0, 4) === "RIFF" && substr($header, 8, 4) === "WAVE",
        "audio/ogg"  => $length >= 27 && substr($header, 0, 4) === "OggS" && ord($header[4]) === 0,
        "audio/mpeg" => ($length >= 10 &&
            substr($header, 0, 3) === "ID3" &&
            in_array(ord($header[3]), [2, 3, 4], true) &&
            ord($header[4]) !== 255 &&
            (ord($header[6]) & 128) === 0 &&
            (ord($header[7]) & 128) === 0 &&
            (ord($header[8]) & 128) === 0 &&
            (ord($header[9]) & 128) === 0) ||
            ($length >= 4 &&
                ord($header[0]) === 255 &&
                (ord($header[1]) & 224) === 224 &&
                (ord($header[1]) & 24) !== 8 &&
                (ord($header[1]) & 6) !== 0 &&
                (ord($header[2]) & 240) !== 240 &&
                (ord($header[2]) & 12) !== 12),
        "video/mp4"  => $length >= 8 &&
            in_array(substr($header, 4, 4), ["ftyp", "wide", "free", "skip", "moov", "mdat"], true),

        // A WebM DocType may occur past the initial sample. EBML prefix is a
        // necessary check, not proof that the full container is decodable.

        "video/webm" => $length >= 5 && str_starts_with($header, "\x1a\x45\xdf\xa3"),
        default      => true,
    };
}

/**
 * Validate the UTF-8 of a ZIP text resource without confusing an inspection
 * limit or read failure with a proven encoding violation.
 *
 * Technical restrictions become INCOMPLETE; invalid UTF-8 becomes INVALID.
 */

function egfCheckZipTextResourceUtf8(
    ZipArchive $zip,
    int $index,
    string $entry,
    int $maxBytes,
    array &$errors,
): void
{
    $stat = $zip->statIndex($index);
    $size = is_array($stat) ? $stat["size"] ?? null : null;

    if (!is_int($size) || $size < 0)
    {
        egfIssue(
            $errors,
            new EgfLimit(
                "Verification unavailable: cannot inspect text/XML resource metadata: " . $entry,
                "advanced_egf_checks",
            ),
        );

        return;
    }

    if ($size > $maxBytes)
    {
        egfIssue(
            $errors,
            new EgfLimit(
                "Safety policy: text/XML resource exceeds the " .
                    $maxBytes .
                    "-byte inspection limit: " .
                    $entry,
                "policy",
            ),
        );

        return;
    }

    $content = $zip->getFromIndex($index);

    if (!is_string($content) || strlen($content) !== $size)
    {
        egfIssue(
            $errors,
            new EgfLimit(
                "Verification unavailable: cannot fully read text/XML resource: " . $entry,
                "advanced_egf_checks",
            ),
        );

        return;
    }

    if (preg_match("//u", $content) !== 1)
    {
        egfIssue($errors, "Text/XML resource is not valid UTF-8: " . $entry);
    }
}

/** Legacy text may use a non-UTF-8 encoding. Test the bytes independently of the path. */

function egfBinaryTextConflict(string $header): ?string
{
    if ( str_starts_with($header, "\xFF\xFE") || str_starts_with($header, "\xFE\xFF") )
    {

        return null;
    }

    $type = egfExtraType("", $header);

    if ( $type === null || $type === "application/xml" || !egfMediaHeaderLooksValid($type, $header) )
    {

        return null;
    }

    if ( $type === "video/mp4" && !str_contains(substr($header, 0, 4), "\0") )
    {

        return null;
    }

    return $type;
}

/** Validate declared type and prefix; this does not guarantee browser decoding. */

function egfCheckResourceHeader(
    ZipArchive $zip,
    string $entry,
    string $mime,
    array &$errors,
    bool $requireUtf8 = true,
): void
{
    $index = $zip->locateName($entry);

    if ($index === false)
    {
        egfIssue($errors, "Missing referenced resource: " . $entry);

        return;
    }

    $stat = $zip->statIndex($index);

    if ( !is_array($stat) )
    {
        egfIssue( $errors, new EgfLimit("Unreadable referenced resource: " . $entry, "zip_read") );

        return;
    }

    if ( (int) $stat["size"] === 0 && $mime !== "text/plain" )
    {
        egfIssue($errors, "Empty referenced media/XML resource: " . $entry);

        return;
    }

    if ($mime === "text/plain")
    {
        $sample = $zip->getFromIndex($index, 64);

        if ( !is_string($sample) )
        {
            egfIssue( $errors, new EgfLimit("Cannot read text resource header: " . $entry, "zip_read") );
        }

        elseif ( ( $binary = egfBinaryTextConflict($sample) ) !== null )
        {
            egfIssue($errors, "Expected text/plain but detected " . $binary . ": " . $entry);
        }

        elseif ($requireUtf8)
        {
            egfCheckZipTextResourceUtf8($zip, $index, $entry, MAX_EGF_TEXT_BYTES, $errors);
        }

        return;
    }

    if ($mime === "application/xml")
    {

        return;
    }

    $header = $zip->getFromIndex($index, 4096);

    if (!is_string($header) || $header === "")
    {
        egfIssue( $errors, new EgfLimit("Cannot read resource header: " . $entry, "zip_read") );

        return;
    }

    $ok = egfMediaHeaderLooksValid($mime, $header);

    if (!$ok)
    {
        egfIssue($errors, "MIME signature mismatch (" . $mime . "): " . $entry);

        return;
    }

    // A valid prefix is not evidence of a decodable MP3/OGG/MP4/WebM resource.
    // Fail closed if the decoder is absent or the verification cannot finish.

    if (
        in_array(
            $mime,
            ["audio/mpeg", "audio/ogg", "audio/wav", "video/mp4", "video/webm", "image/jpeg"],
            true,
        )
    )
    {
        egfCheckDecodedZipMedia($zip, $entry, $mime, $errors);
    }

    // The streaming PNG/JPEG structural inspectors plus FFmpeg are authoritative.
    // Do not reject a valid image merely because an optional GD build cannot
    // decode a particular pixel format supported by the EGF MIME specification.

}

function egfCheckResourceItem(
    ZipArchive $zip,
    SimpleXMLElement $item,
    string $role,
    string $baseFile,
    string $label,
    array &$errors,
    bool $allowInlineText = false,
    bool $requireUtf8     = true,
): ?string
{
    $allowed = egfRoleMimeTypes($role);

    if ($allowed === null)
    {
        egfIssue($errors, $label . ": unknown EGF resource role \"" . $role . "\".");

        return null;
    }

    $type = (string) $item["media-type"];

    if ( !in_array($type, $allowed, true) )
    {
        egfIssue(
            $errors,
            $label .
                ": media-type \"" .
                $type .
                "\" is invalid for " .
                $role .
                " (allowed: " .
                implode(", ", $allowed) .
                ").",
        );
    }

    $href = (string) $item["href"];

    if ($href === "")
    {
        if (
            $allowInlineText &&
            $type === "text/plain" &&
            !isset($item["href"]) &&
            trim( (string) $item ) !== ""
        )
        {

            return null;
        }

        egfIssue(
            $errors,
            $label .
                ": " .
                $role .
                " needs a resource href" .
                ($allowInlineText ? " or inline text" : "") .
                ".",
        );

        return null;
    }

    $resolved = resolveZipRelativePath($baseFile, $href);

    if ($resolved === null)
    {
        egfIssue($errors, $label . ": invalid href: " . $href);

        return null;
    }

    if ( in_array($type, $allowed, true) )
    {
        egfCheckResourceHeader($zip, $resolved, $type, $errors, $requireUtf8);
    }

    return $resolved;
}

function egfCheckBooleanAttribute(
    SimpleXMLElement $item,
    string $attr,
    string $label,
    array &$errors,
    bool $required = false,
): void
{
    if ( !isset($item[$attr]) )
    {
        if ($required)
        {
            egfIssue($errors, $label . ": missing attribute " . $attr . ".");
        }

        return;
    }

    if ( !in_array( (string) $item[$attr], ["true", "false"], true ) )
    {
        egfIssue($errors, $label . ": " . $attr . " must be \"true\" or \"false\".");
    }
}

/**
 * Walk every namespace, including extension elements. When a role or
 * section requires an unqualified name, use XPath or check its namespace.
 *
 * @return SimpleXMLElement[]
 */

function egfAllXmlChildren(SimpleXMLElement $node): array
{

    return $node->xpath("./*") ?: [];
}

function egfElementHasNoNamespace(SimpleXMLElement $node): bool
{

    return !empty( $node->xpath("self::*[namespace-uri() = \"\"]") );
}

/** Each XPath selects the elements violating one package requirement. */

function egfApplyRules(SimpleXMLElement $xml, string $group, string $path, array &$errors): void
{
    static $rules = null;

    if ($rules === null)
    {
        $json  = @file_get_contents(__DIR__ . "/package_rules.json");
        $rules = is_string($json) ? json_decode($json, true) : [];
    }

    $expectedSizes = [
        "container" => 1,
        "core"      => 2,
        "core11"    => 4,
        "scene11"   => 1
    ];

    if (
        empty($rules[$group]) ||
        !is_array($rules[$group]) ||
        count($rules[$group]) < ($expectedSizes[$group] ?? 1)
    )
    {
        egfIssue(
            $errors,
            new EgfLimit(
                "Verification unavailable: missing EGF rule group " . $group . ".",
                "advanced_egf_checks",
            ),
        );

        return;
    }

    foreach ($rules[$group] as $rule)
    {
        if (
            !is_string($rule["select"] ?? null) ||
            trim($rule["select"]) === "" ||
            !is_string($rule["clause"] ?? null) ||
            !is_string($rule["message"] ?? null)
        )
        {
            egfIssue( $errors, new EgfLimit("Malformed EGF rule in " . $group . ".", "rules") );

            continue;
        }

        $matches = @$xml->xpath($rule["select"]);

        if ( !is_array($matches) )
        {
            egfIssue(
                $errors,
                new EgfLimit(
                    "Verification unavailable: cannot evaluate EGF §" . $rule["clause"] . ".",
                    "advanced_egf_checks",
                ),
            );

            continue;
        }

        foreach ($matches as $match)
        {
            $id = (string) $match["id"];
            egfIssue(
                $errors,
                $path .
                    " §" .
                    $rule["clause"] .
                    " <" .
                    $match->getName() .
                    ">" .
                    ($id === "" ? "" : " [" . $id . "]") .
                    ": " .
                    $rule["message"],
            );
        }
    }
}

/** Check every relative href/full-path, including those in unknown extension elements. */

function egfCheckXmlPaths(
    ZipArchive $zip,
    SimpleXMLElement $node,
    string $baseFile,
    array &$errors,
    string $element = "",
): void
{
    $element = $element === "" ? $node->getName() : $element . "/" . $node->getName();

    foreach ($node->attributes() as $attrName => $attrValue)
    {
        $name  = (string) $attrName;
        $value = (string) $attrValue;

        if ($name === "media-type")
        {
            $token     = "[A-Za-z0-9!#$%&'*+.^_`|~-]+";
            $parameter = $token . "[ \\t]*=[ \\t]*(?:" . $token . "|\"(?:[^\"\\\\\\r\\n]|\\\\[^\\r\\n])*\")";

            if (
                !preg_match("@^" . $token . "/" . $token . "(?:[ \\t]*;[ \\t]*" . $parameter . ")*$@D", $value)
            )
            {
                egfIssue($errors, $baseFile . ": invalid MIME type in " . $element . ".");
            }
        }

        if ($name !== "href" && $name !== "full-path")
        {

            continue;
        }

        $resolved =
            $name === "href" ? resolveZipRelativePath($baseFile, $value) : normalizeZipInternalPath($value);

        if ($resolved === null || $resolved === "")
        {
            egfIssue($errors, $baseFile . ": invalid " . $name . " in " . $element . ": " . $value);
        }

        elseif ($zip->locateName($resolved) === false)
        {
            egfIssue($errors, $baseFile . ": missing resource referenced by " . $element . ": " . $resolved);
        }
    }

    foreach (egfAllXmlChildren($node) as $child)
    {
        egfCheckXmlPaths($zip, $child, $baseFile, $errors, $element);
    }
}

/** Do not reject unknown extra XML elements/attributes: EGF 10.2 requires tolerance. */

function egfValidateSceneXml(
    ZipArchive $zip,
    string $xmlPath,
    string $role,
    string $version,
    array &$errors,
    ?EgfReview $review = null,
): void
{
    $xml = getZipEntryContents($zip, $xmlPath, MAX_EGF_SCENE_XML_BYTES);

    if ($xml === null)
    {
        $stat = $zip->statName($xmlPath);
        egfIssue(
            $errors,
            new EgfLimit(
                is_array($stat) && ($stat["size"] ?? 0) > MAX_EGF_SCENE_XML_BYTES
                    ? "Safety policy: Scene XML is too large to inspect: " . $xmlPath
                    : $xmlPath . ": unreadable Scene XML.",
                "scene_read",
            ),
        );

        return;
    }

    $scene = egfParsePackageXml($xml, $xmlPath, $version === "1.1", $errors);

    if ($scene === false)
    {

        return;
    }

    if ( $scene->getName() !== $role || !egfElementHasNoNamespace($scene) )
    {
        egfIssue($errors, $xmlPath . ": invalid XML/root (expected <" . $role . ">).");

        return;
    }

    if ($version === "1.1")
    {
        egfApplyRules($scene, "scene11", $xmlPath, $errors);
    }

    $review?->scene($scene, $xmlPath, $role, $version);

    // Check unqualified local EGF items even under an extension wrapper.

    foreach ($scene->xpath("./*//item[@role]") ?: [] as $nested)
    {
        $local = (string) $nested["role"];

        if (
            !in_array(
                $local,
                ["label", "content", "credit_field", "answer_to_guess", "correct_answer"],
                true,
            ) &&
            egfRoleMimeTypes($local) === null
        )
        {
            egfIssue($errors, $xmlPath . ": unknown nested item role " . $local . ".");
        }
    }

    $counts = [];
    $items  = [];

    foreach ($scene->xpath("./item") ?: [] as $child)
    {
        $sub = (string) $child["role"];

        if (trim($sub) === "")
        {
            egfIssue($errors, $xmlPath . ": Scene item without role.");

            continue;
        }

        $counts[$sub] = ($counts[$sub] ?? 0) + 1;
        $items[]      = [$sub, $child];
    }

    $expected = [];
    $groups   = [];
    $exact    = null;

    if ($role === "mcq_simple")
    {
        $expected   = [
            "mcq_good_answer_feedback_audio"  => 1,
            "mcq_wrong_answer_feedback_audio" => 1
        ];
        $modalities = $version === "1.0" ? ["text", "image", "audio"] : ["text", "image", "audio", "video"];
        $groups[]   = array_map(fn($s) => "mcq_question_" . $s, $modalities);
        $groups[]   = array_map(fn($s) => "good_answer_" . $s, $modalities);

        foreach ([1, 2, 3] as $n)
        {
            $groups[] = array_map(fn($s) => "wrong_answer_" . $s . $n, $modalities);
        }

        $exact = 7;
    }

    elseif ($role === "hangman_simple")
    {
        $expected = [
            "good_answer_audio"  => 1,
            "wrong_answer_audio" => 1,
            "answer_to_guess"    => 1
        ];

        for ($n = 1; $n <= 9; $n++)
        {
            $expected["hangman_status_" . sprintf("%02d", $n)] = 1;
        }

        $exact = 12;
    }

    elseif ( in_array($role, ["question_simple", "true_or_false_simple"], true) )
    {
        $expected = [
            "good_answer_feedback_audio"                                       => 1,
            "wrong_answer_feedback_audio"                                      => 1,
            $role === "question_simple" ? "answer_to_guess" : "correct_answer" => 1,
        ];
        $groups[] = ["question_text", "question_image", "question_audio", "question_video"];
        $exact    = 4;
    }

    elseif ( in_array($role, ["game_title_simple", "congratulations_simple", "game_over_simple"], true) )
    {
        $stem     = substr($role, 0, -7);
        $expected = [
            $stem . "_image" => 1,
            $stem . "_audio" => 1
        ];
        $exact    = 2;
    }

    if ($role === "credits_simple")
    {
        if (count($items) < 1)
        {
            egfIssue($errors, $xmlPath . ": at least one credit_field required.");
        }

        foreach ($items as [$sub, $field])
        {
            if ($sub !== "credit_field")
            {
                egfIssue($errors, $xmlPath . ": only credit_field items permitted in credits.");

                continue;
            }

            $parts = [];
            $count = 0;

            foreach ($field->xpath("./item") ?: [] as $child)
            {
                $count++;
                $name         = (string) $child["role"];
                $parts[$name] = ($parts[$name] ?? 0) + 1;

                if (
                    !in_array($name, ["label", "content"], true) ||
                    isset($child["href"]) ||
                    trim( (string) $child ) === ""
                )
                {
                    egfIssue($errors, $xmlPath . ": credit_field must contain inline label/content text.");
                }
            }

            if ($count !== 2 || ($parts["label"] ?? 0) !== 1 || ($parts["content"] ?? 0) !== 1)
            {
                egfIssue($errors, $xmlPath . ": each credit_field needs exactly one label and one content.");
            }
        }

        return;
    }

    if ($exact !== null && count($items) !== $exact)
    {
        egfIssue(
            $errors,
            $xmlPath . ": " . $role . " requires " . $exact . " item elements; found " . count($items) . ".",
        );
    }

    foreach ($expected as $sub => $count)
    {
        if ( ($counts[$sub] ?? 0) !== $count )
        {
            egfIssue($errors, $xmlPath . ": expected " . $count . " item(s) with role " . $sub . ".");
        }
    }

    foreach ($groups as $group)
    {
        $found = 0;

        foreach ($group as $sub)
        {
            $found += $counts[$sub] ?? 0;
        }

        if ($found !== 1)
        {
            egfIssue($errors, $xmlPath . ": exactly one of [" . implode(", ", $group) . "] is required.");
        }
    }

    $allowed = array_keys($expected);

    foreach ($groups as $group)
    {
        array_push($allowed, ...$group);
    }

    foreach ($items as [$sub, $item])
    {
        $label = $xmlPath . " (role=" . $sub . ")";

        if ( str_starts_with($sub, "x-") )
        {
            egfIssue(
                $errors,
                $label . ": custom x- role is not permitted in a strictly conforming EGF package.",
            );
        }

        if ( !in_array($sub, $allowed, true) )
        {
            egfIssue($errors, $label . ": not a permitted " . $role . " role for EGF " . $version . ".");

            continue;
        }

        if ( in_array($sub, ["answer_to_guess", "correct_answer"], true) )
        {
            if (!isset($item["value"]) || trim( (string) $item["value"] ) === "")
            {
                egfIssue($errors, $label . ": nonempty value required.");
            }

            if ($sub === "answer_to_guess")
            {
                egfCheckBooleanAttribute($item, "case-sensitive", $label, $errors, true);

                if ($version === "1.1")
                {
                    egfCheckBooleanAttribute($item, "diacritic-sensitive", $label, $errors);
                }
            }

            elseif ( !in_array( (string) $item["value"], ["true", "false"], true ) )
            {
                egfIssue($errors, $label . ": correct_answer must be \"true\" or \"false\".");
            }

            continue;
        }

        $inline = in_array(
            $sub,
            [
                "mcq_question_text",
                "good_answer_text",
                "wrong_answer_text1",
                "wrong_answer_text2",
                "wrong_answer_text3",
            ],
            true,
        );
        egfCheckResourceItem($zip, $item, $sub, $xmlPath, $label, $errors, $inline, $version === "1.1");
    }
}

/** Inspect xmlns declarations on metadata itself, not only the document root. */

function egfMetadataDeclaredNamespaces(SimpleXMLElement $metadata): array
{
    $result = [];

    if ( function_exists("dom_import_simplexml") )
    {
        $element = dom_import_simplexml($metadata);

        if ($element instanceof DOMElement)
        {
            foreach (["dc", "dcterms"] as $prefix)
            {
                $result[$prefix] = $element->getAttributeNS("http://www.w3.org/2000/xmlns/", $prefix);
            }
        }
    }

    // Some SimpleXML/DOM combinations lose namespace attributes in child node views.

    if ( ($result["dc"] ?? "") === "" || ($result["dcterms"] ?? "") === "" )
    {
        $raw = $metadata->asXML();

        if ( is_string($raw) && preg_match("/<metadata\\b([^>]*)>/s", $raw, $matches) )
        {
            foreach (["dc", "dcterms"] as $prefix)
            {
                if ( preg_match("/(?:^|\\s)xmlns:" . $prefix . "\\s*=\\s*(['\\\"])(.*?)\\1/s", $matches[1], $m) )
                {
                    $result[$prefix] = html_entity_decode($m[2], ENT_QUOTES | ENT_XML1, "UTF-8");
                }
            }
        }
    }

    return $result;
}

/** Check every declared role and referenced content, with 1.0/1.1 differences. */

function validateEgfAdvancedChecks(
    ZipArchive $zip,
    SimpleXMLElement $egf,
    string $corePath,
    string $version,
    array $sequenceRefs,
    ?SimpleXMLElement $container = null,
    ?EgfReview $review           = null,
): array
{
    $errors = [];
    $review?->core($egf, $corePath, $version, $container);
    $counts = [];

    foreach ($egf->xpath("./metadata | ./manifest | ./sequence | ./settings") ?: [] as $child)
    {
        $name          = $child->getName();
        $counts[$name] = ($counts[$name] ?? 0) + 1;
    }

    foreach (["metadata", "manifest", "sequence", "settings"] as $name)
    {
        if ( ($counts[$name] ?? 0) !== 1 )
        {
            egfIssue($errors, "EGF core must contain exactly one <" . $name . "> element.");
        }
    }

    egfApplyRules($egf, "core", $corePath, $errors);

    if ($version === "1.1")
    {
        egfApplyRules($egf, "core11", $corePath, $errors);
    }

    $metadata = $egf->xpath("./metadata")[0] ?? null;

    if ($metadata !== null)
    {
        $ns = egfMetadataDeclaredNamespaces($metadata);

        if (
            ($ns["dc"] ?? "") !== "http://purl.org/dc/elements/1.1/" ||
            ($ns["dcterms"] ?? "") !== "http://purl.org/dc/terms/"
        )
        {
            egfIssue($errors, "Metadata must declare the dc and dcterms XML namespaces on <metadata>.");
        }

        $dc = $metadata->children("http://purl.org/dc/elements/1.1/");

        foreach (["title", "language"] as $field)
        {
            if (count($dc->{$field}) < 1 || trim( (string) $dc->{$field}[0] ) === "")
            {
                egfIssue($errors, "Metadata requires a nonempty dc:" . $field . ".");
            }
        }
    }

    $items         = $egf->xpath("./manifest/item") ?: [];
    $roles         = egfManifestRoles($version);
    $itemsById     = [];
    $manifestItems = [];

    foreach ($items as $item)
    {
        $id   = (string) $item["id"];
        $role = (string) $item["role"];

        if ($id === "" || $role === "")
        {

            continue;
        }

        $itemsById[$id]     = $role;
        $manifestItems[$id] = $item;

        if ( !in_array($role, $roles, true) )
        {
            egfIssue(
                $errors,
                "Manifest item " . $id . ": \"" . $role . "\" is not a core EGF " . $version . " role.",
            );

            continue;
        }

        if ($role === "max_wrong_answers")
        {

            continue;
        }

        $label = "Manifest item " . $id;
        egfCheckResourceItem($zip, $item, $role, $corePath, $label, $errors, false, $version === "1.1");

        if ( $version === "1.1" && in_array($role, ["audio_simple", "video_simple"], true) )
        {
            egfCheckBooleanAttribute($item, "enable-next-button-at-start", $label, $errors);
        }
    }

    $review?->scopes($egf, $version, $sequenceRefs, $itemsById);
    $positions = [];

    foreach ($sequenceRefs as $position => $id)
    {
        $positions[$id] = $position;
    }

    $end = count($sequenceRefs) - 3;

    foreach ($sequenceRefs as $position => $id)
    {
        $role = $itemsById[$id] ?? "";

        if ($role === "")
        {

            continue;
        }

        if ( !in_array($role, egfSceneRoles($version), true) )
        {
            egfIssue($errors, "Sequence ref \"" . $id . "\" does not reference an EGF " . $version . " Scene.");
        }

        elseif (
            !in_array(
                $role,
                ["game_title_simple", "congratulations_simple", "game_over_simple", "credits_simple"],
                true,
            ) &&
            ($position === 0 || $position >= $end)
        )
        {
            egfIssue($errors, "Gameplay Scene " . $id . " must be between Game Title and Congratulations.");
        }
    }

    $settingsRoles =
        $version === "1.0"
            ? ["max_wrong_answers", "background_audio"]
            : ["max_wrong_answers", "background_audio", "foreground_audio"];

    foreach ($egf->xpath("./settings/setting") ?: [] as $setting)
    {
        $ref = (string) $setting["ref"];

        if ( isset($itemsById[$ref]) && !in_array($itemsById[$ref], $settingsRoles, true) )
        {
            egfIssue($errors, "Setting \"" . $ref . "\" refers to a non-setting role.");
        }
    }

    foreach ($items as $item)
    {
        $role = (string) $item["role"];
        $id   = (string) $item["id"];

        if ($role === "background_audio" && $version === "1.1")
        {
            $from = (string) $item["scope-from"];
            $to   = (string) $item["scope-to"];

            if (isset($positions[$from], $positions[$to]) && $positions[$from] > $positions[$to])
            {
                egfIssue($errors, "background_audio " . $id . ": effective scope-from is after scope-to.");
            }
        }
    }

    // Validate each distinct (document, role) even when unused by the sequence.

    $validatedScenes = [];

    foreach ($items as $item)
    {
        $role = (string) $item["role"];

        if (
            !in_array($role, egfSceneRoles($version), true) ||
            egfRoleMimeTypes($role) !== ["application/xml"]
        )
        {

            continue;
        }

        $href      = (string) $item["href"];
        $scenePath = resolveZipRelativePath($corePath, $href);

        if ($scenePath !== null && $zip->locateName($scenePath) !== false)
        {
            if ( !isset($validatedScenes[$role][$scenePath]) )
            {
                $validatedScenes[$role][$scenePath] = true;
                egfValidateSceneXml($zip, $scenePath, $role, $version, $errors, $review);
            }
        }
    }

    // Deep XML dependency traversal, text encodings and PNG/WAVE/JPEG structure.

    egfDeepPackageChecks($zip, $egf, $corePath, $version, $errors, $container, $review);

    return $errors;
}
