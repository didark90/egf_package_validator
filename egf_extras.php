<?php

declare(strict_types=1);

/** Recognize XML formats in the absence of an explicit media type. */

function egfHasXmlExtension(string $name): bool
{

    return in_array(
        strtolower( pathinfo($name, PATHINFO_EXTENSION) ),
        ["xml", "xhtml", "svg", "xsl", "xslt"],
        true,
    );
}

/** Return null if the sample ends before the root name or its namespace can be resolved. */

function egfProbeXsltRoot(string $sample): ?bool
{
    $start = str_starts_with($sample, "\xEF\xBB\xBF") ? 3 : 0;

    while (true)
    {
        $start += strspn($sample, " \t\r\n", $start);

        if (substr($sample, $start, 4) === "<!--")
        {
            $end = strpos($sample, "-->", $start + 4);

            if ($end === false)
            {

                return null;
            }

            $start = $end + 3;
        }

        elseif (substr($sample, $start, 2) === "<?")
        {
            $end = strpos($sample, "?>", $start + 2);

            if ($end === false)
            {

                return null;
            }

            $start = $end + 2;
        }

        else
        {

            break;
        }
    }

    $root = "~\\G<(?:([^\\s:<>/]+):)?(?:stylesheet|transform|package)(?=[\\s/>])~";

    if (preg_match($root, $sample, $match, 0, $start) !== 1)
    {
        if ( $start === strlen($sample) || ($sample[$start] === "<" && strpos($sample, ">", $start) === false) )
        {

            return null;
        }

        return false;
    }

    $binding = isset($match[1]) ? "xmlns:" . $match[1] : "xmlns";
    $start  += strlen($match[0]);

    // Scan quoted values so a greater-than sign in an attribute cannot end the tag early.

    $attribute = "~\\G\\s+([^\\s=/>]+)\\s*=\\s*([\"'])~";

    while (preg_match($attribute, $sample, $attr, 0, $start) === 1)
    {
        $start += strlen($attr[0]);
        $end    = strpos($sample, $attr[2], $start);

        if ($end === false)
        {

            return null;
        }

        if ($attr[1] === $binding)
        {
            $uri = substr($sample, $start, $end - $start);

            return html_entity_decode($uri, ENT_QUOTES | ENT_XML1, "UTF-8") ===
                "http://www.w3.org/1999/XSL/Transform";
        }

        $start = $end + 1;
    }

    return strpos($sample, ">", $start) === false ? null : false;
}

function egfLooksLikeXslt(string $sample): bool
{

    return egfProbeXsltRoot($sample) === true;
}

/** Bound additional reads and send unresolved, oversized XML candidates to the existing size check. */

function egfProbeZipXml(ZipArchive $zip, int $index, string $name, bool $optional = false): bool
{
    if ( !$optional && egfHasXmlExtension($name) )
    {

        return true;
    }

    $sample = $zip->getFromIndex($index, 4096);

    if ( !is_string($sample) )
    {

        return false;
    }

    if ( egfHasXmlProlog($sample) )
    {

        return true;
    }

    $inferred = $optional ? egfExtraType($name, $sample) : null;

    if ($inferred !== null)
    {

        return $inferred === "application/xml";
    }

    $probe = egfProbeXsltRoot($sample);

    if ($probe !== null || strlen($sample) < 4096)
    {

        return $probe === true;
    }

    $size = $zip->statIndex($index)["size"] ?? 0;

    if ( $size <= strlen($sample) )
    {

        return false;
    }

    $sample = $zip->getFromIndex($index, MAX_EGF_SCENE_XML_BYTES);

    if ( !is_string($sample) )
    {

        return true;
    }

    return egfProbeXsltRoot($sample) ?? ($size > MAX_EGF_SCENE_XML_BYTES);
}

function egfIsXmlMime(string $mime): bool
{

    return in_array($mime, ["application/xml", "text/xml", "text/xsl"], true) ||
        str_ends_with($mime, "+xml");
}

/** Infer a test to run, never invent a binding EGF media-type for a spare file. */

function egfExtraType(string $name, string $sample): ?string
{
    if ( str_starts_with($sample, "\x89PNG\r\n\x1A\n") )
    {

        return "image/png";
    }

    if ( str_starts_with($sample, "\xff\xd8\xff") )
    {

        return "image/jpeg";
    }

    if (str_starts_with($sample, "RIFF") && substr($sample, 8, 4) === "WAVE")
    {

        return "audio/wav";
    }

    if ( str_starts_with($sample, "OggS") )
    {

        return "audio/ogg";
    }

    if (
        str_starts_with($sample, "ID3") ||
        (strlen($sample) >= 4 && ord($sample[0]) === 255 && (ord($sample[1]) & 224) === 224)
    )
    {

        return "audio/mpeg";
    }

    if (substr($sample, 4, 4) === "ftyp")
    {

        return "video/mp4";
    }

    if ( str_starts_with($sample, "\x1A\x45\xDF\xA3") )
    {

        return "video/webm";
    }

    if ( egfHasXmlExtension($name) || egfHasXmlProlog($sample) || egfLooksLikeXslt($sample) )
    {

        return "application/xml";
    }

    return match ( strtolower( pathinfo($name, PATHINFO_EXTENSION) ) )
    {
        "png"         => "image/png",
        "jpg", "jpeg" => "image/jpeg",
        "wav"         => "audio/wav",
        "ogg", "oga"  => "audio/ogg",
        "mp2", "mp3"  => "audio/mpeg",
        "mp4"         => "video/mp4",
        "webm"        => "video/webm",
        default       => null,
    };
}

function egfHasXmlProlog(string $sample): bool
{

    return preg_match("/^(?:\\xEF\\xBB\\xBF)?<\\?xml[ \\t\\r\\n]/", $sample) === 1;
}

/** All entries have already passed ZIP/CRC checks. Additional checks on unreachable
 * files are advisory. The mandatory EGF 1.1 text encoding check runs separately. */

function egfReviewExtra(
    ZipArchive $zip,
    int $i,
    string $name,
    string $sample,
    string $class,
    EgfReview $review,
    string|EgfLimit|null $xmlIssue,
    bool $inspectedXml = false,
): void
{
    ++$review->extraCount;
    $type     = $inspectedXml ? "application/xml" : egfExtraType($name, $sample);
    $findings = [];
    $checks   = ["zip_crc"];

    if ($type === "application/xml")
    {
        $checks[] = "xml";

        if ($xmlIssue !== null)
        {
            $findings[] = $xmlIssue;
        }

        else
        {
            $checks[] = "paths";
        }
    }

    elseif ($type !== null)
    {
        $checks[] = "media";
        egfCheckResourceHeader($zip, $name, $type, $findings);
        $issue = match ($type)
        {
            "image/png"  => egfInspectPng($zip, $name),
            "image/jpeg" => egfInspectJpeg($zip, $name),
            "audio/wav"  => egfInspectWav($zip, $name),
            default      => null,
        };

        if ($issue !== null)
        {
            $findings[] = $issue;
        }
    }

    $review->note("unreferenced", $name . ": no incoming reference found in the inspected XML.", "info");

    foreach ($findings as $finding)
    {
        $review->note(
            $finding instanceof EgfLimit ? "extra_unchecked" : "extra_problem",
            $name . ": advisory check (" . $type . "): " . (string) $finding,
        );
    }

    $stat             = $zip->statIndex($i);
    $review->extras[] = [
        "path"                 => $name,
        "bytes"                => $stat["size"] ?? null,
        "classification"       => $class,
        "inferred_type"        => $type,
        "supplementary_checks" => $checks,
        "advisory_count"       => count($findings),
    ];
}
