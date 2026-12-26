<?php

declare(strict_types=1);

/**
 * Fail-closed validation of audio/mpeg, audio/ogg, video/mp4 and video/webm.
 * A file signature is NOT sufficient evidence of a decodable media resource.
 * The validator invokes FFprobe and FFmpeg without a shell and never uses URLs.
 * The decoder is untrusted-input-facing: use a restricted PHP worker/container.
 */

const EGF_FFPROBE_BINARY               = "ffprobe";
const EGF_FFMPEG_BINARY                = "ffmpeg";
const EGF_MEDIA_PROBE_TIMEOUT_SECONDS  = 20;
const EGF_MEDIA_DECODE_TIMEOUT_SECONDS = 90;
const EGF_MEDIA_PROCESS_OUTPUT_LIMIT   = 65536;

// Operational budgets per package, independent of EGF format conformance.

const EGF_MEDIA_TOTAL_BUDGET_SECONDS   = 180;
const EGF_MEDIA_MAX_DECODED_RESOURCES  = 80;

require_once __DIR__ . "/egf_containers.php";

/** Keep ffprobe JSON and diagnostics separate. Reserve time in the same package clock. */

function egfRunMediaCommand(
    array $command,
    int $seconds,
    bool $keepOutputTail = false,
    ?float $deadline     = null,
): array
{
    $until   = min(microtime(true) + $seconds, $deadline ?? INF);
    $failure = [
        "ok"          => false,
        "output"      => "",
        "stderr"      => "",
        "unavailable" => true,
        "timed_out"   => false
    ];

    if (microtime(true) >= $until)
    {

        return [
            "timed_out"   => true,
            "unavailable" => false
        ] + $failure;
    }

    if ( !is_callable("proc_open") )
    {

        return $failure;
    }

    try
    {
        $process = @proc_open($command, [["pipe", "r"], ["pipe", "w"], ["pipe", "w"]], $pipes, null, null, [
            "bypass_shell" => true,
        ]);
    }
    catch (Throwable $e)
    {

        return $failure;
    }

    if ( !is_resource($process) )
    {

        return $failure;
    }

    fclose($pipes[0]);
    $buffers = [
        1 => "",
        2 => ""
    ];

    foreach ([1, 2] as $fd)
    {
        stream_set_blocking($pipes[$fd], false);
    }

    $drain = static function (int $fd) use (&$buffers, $pipes, $keepOutputTail): void
    {
        // Bound each drain so continuous output cannot starve the deadline check.

        for ($i = 0; $i < 16; ++$i)
        {
            $chunk = fread($pipes[$fd], 8192);

            if ($chunk === false || $chunk === "")
            {

                return;
            }

            $buffers[$fd] =
                $fd === 2 || $keepOutputTail
                    ? substr($buffers[$fd] . $chunk, -EGF_MEDIA_PROCESS_OUTPUT_LIMIT)
                    : substr($buffers[$fd] . $chunk, 0, EGF_MEDIA_PROCESS_OUTPUT_LIMIT);
        }
    };

    $timedOut = false;

    do
    {
        $drain(1);
        $drain(2);
        $state = proc_get_status($process);

        if (!$state["running"])
        {

            break;
        }

        $remaining = $until - microtime(true);

        if ($remaining <= 0)
        {
            $timedOut = true;
            @proc_terminate($process, 9);

            break;
        }

        usleep( min( 10000, (int) ($remaining * 1000000) ) );
    }
    while (true);

    foreach ([1, 2] as $fd)
    {
        $drain($fd);
        fclose($pipes[$fd]);
    }

    $closed = proc_close($process);
    $code   = $state["exitcode"] >= 0 ? $state["exitcode"] : $closed;

    return [
        "ok"          => !$timedOut && $code === 0,
        "unavailable" => in_array($code, [126, 127], true),
        "timed_out"   => $timedOut,
        "output"      => $buffers[1],
        "stderr"      => $buffers[2],
    ];
}

/** Actual decoded timeline reported by FFmpeg, not the container's advertised duration. */

function egfDecodedMediaEndSeconds(string $output): ?float
{
    if (preg_match("/(?:^|\\r?\\n)progress=end(?:\\r?\\n|$)/", $output) !== 1)
    {

        return null;
    }

    // FFmpeg reports microseconds under out_time_us (and older out_time_ms).

    if (preg_match_all("/(?:^|\\r?\\n)out_time_(?:us|ms)=([0-9]+)(?=\\r?\\n|$)/", $output, $matches) < 1)
    {

        return null;
    }

    $last = (float) end($matches[1]);

    return is_finite($last) && $last > 0 ? $last / 1000000 : null;
}

/** Strictly inspect the real container, streams and decoding through to EOF. */

function egfMediaVerifierAvailable(?float $deadline = null): bool
{
    static $available = null;

    if ($available !== null)
    {

        return $available;
    }

    if ( !is_callable("proc_open") )
    {

        return $available = false;
    }

    foreach ([EGF_FFPROBE_BINARY, EGF_FFMPEG_BINARY] as $binary)
    {
        $check = egfRunMediaCommand([$binary, "-version"], 5, false, $deadline);

        if (!$check["ok"])
        {

            return false;
        }
    }

    return $available = true;
}

function egfInspectDecodedMediaFile(string $path, string $mime, ?float $deadline = null): string|EgfLimit|null
{
    if (
        !in_array(
            $mime,
            ["audio/mpeg", "audio/ogg", "audio/wav", "video/mp4", "video/webm", "image/jpeg"],
            true,
        )
    )
    {

        return "Unsupported strict media type.";
    }

    if (!is_file($path) || !is_readable($path) || filesize($path) === 0)
    {

        return "Media resource is empty or unreadable.";
    }

    if ( !egfMediaVerifierAvailable($deadline) )
    {

        return new EgfLimit(
            "Verification unavailable: FFprobe and FFmpeg must both be installed and executable.",
            "egf_media_checks",
        );
    }

    $containerIssue = match ($mime)
    {
        "video/mp4"  => egfMp4Brands($path),
        "video/webm" => egfWebmDocType($path),
        default      => null,
    };

    if ($containerIssue !== null)
    {

        return $containerIssue;
    }

    $probeCommand = [EGF_FFPROBE_BINARY, "-v", "error", "-protocol_whitelist", "file,pipe"];

    if ($mime === "audio/mpeg")
    {
        $probeCommand[] = "-count_frames";
    }

    array_push(
        $probeCommand,
        "-show_entries",
        "format=format_name,duration:stream=codec_type,codec_name,nb_read_frames,sample_rate:stream_disposition=attached_pic",
        "-of",
        "json",
        $path,
    );
    $probe = egfRunMediaCommand($probeCommand, EGF_MEDIA_PROBE_TIMEOUT_SECONDS, false, $deadline);

    if ($probe["unavailable"])
    {

        return new EgfLimit("Verification unavailable: ffprobe could not be executed.", "egf_media_checks");
    }

    if ( !($probe["ok"] ?? false) )
    {

        return !empty($probe["timed_out"])
            ? new EgfLimit("Verification unavailable: media probe timed out.", "media")
            : "Media container could not be parsed by ffprobe.";
    }

    $metadata = json_decode($probe["output"], true);

    if (
        !is_array($metadata) ||
        !isset($metadata["format"]["format_name"]) ||
        !isset($metadata["streams"]) ||
        !is_array($metadata["streams"])
    )
    {

        return new EgfLimit(
            "Verification unavailable: incomplete FFprobe stream report.",
            "egf_media_checks",
        );
    }

    $formats = explode(",", (string) $metadata["format"]["format_name"]);
    $types   = [];
    $streams = [];

    foreach ($metadata["streams"] as $stream)
    {
        if ( !is_array($stream) )
        {

            continue;
        }

        $type = $stream["codec_type"] ?? "";

        if ($type === "video" && (int) ($stream["disposition"]["attached_pic"] ?? 0) === 1)
        {

            continue;
        }

        $codec = $stream["codec_name"] ?? "";

        if ( in_array($type, ["audio", "video"], true) )
        {
            if (!is_string($codec) || $codec === "" || $codec === "unknown")
            {

                return new EgfLimit(
                    "Verification unavailable: FFmpeg cannot identify this codec.",
                    "egf_media_checks",
                );
            }

            $types[$type] = true;
            $streams[]    = [$type, $codec];
        }
    }

    if ($streams === [])
    {

        return "Media contains no decodable audio or video streams.";
    }

    $audio = str_starts_with($mime, "audio/");

    if ( $audio && ( !isset($types["audio"]) || isset($types["video"]) ) )
    {

        return "Audio resource must contain an audio stream, not a video stream.";
    }

    if ( !$audio && !isset($types["video"]) )
    {

        return "Video resource contains no video stream.";
    }

    $expected = match ($mime)
    {
        "audio/mpeg" => ["mp3"],
        "audio/wav"  => ["wav"],
        "image/jpeg" => ["jpeg_pipe", "image2"],
        "audio/ogg"  => ["ogg"],
        "video/mp4"  => ["mov", "mp4"],
        "video/webm" => ["matroska", "webm"],
    };

    if (array_intersect($formats, $expected) === [])
    {

        return "Actual media container does not match the declared MIME type.";
    }

    if (
        $mime === "image/jpeg" &&
        count( array_filter($streams, static fn(array $s): bool => $s[0] === "video" && $s[1] === "mjpeg") ) !==
            count($streams)
    )
    {

        return "JPEG resource is not encoded as a JPEG image.";
    }

    if (
        $mime === "audio/mpeg" &&
        count(
            array_filter( $streams, static fn(array $s): bool => in_array($s[1], ["mp1", "mp2", "mp3"], true) ),
        ) !== count($streams)
    )
    {

        return "audio/mpeg requires MPEG audio layer I, II or III.";
    }

    if ($mime === "audio/mpeg")
    {
        // A broken MP3 may carry an intact Xing/VBR header advertising a long
        // duration, while only a few actual audio frames remain. FFmpeg can
        // otherwise exit successfully after decoding just those few frames.

        $duration   = (float) ($metadata["format"]["duration"] ?? 0);
        $frames     = 0;
        $sampleRate = 0;

        foreach ($metadata["streams"] as $stream)
        {
            if ( ($stream["codec_type"] ?? "") === "audio" )
            {
                $frames +=
                    preg_match( "/^[0-9]+$/D", (string) ($stream["nb_read_frames"] ?? "") ) === 1
                        ? (int) $stream["nb_read_frames"]
                        : 0;
                $sampleRate = (int) ($stream["sample_rate"] ?? 0);
            }
        }

        if ($frames < 1 || $sampleRate < 8000)
        {

            return "MP3 audio frames or sample rate could not be verified.";
        }

        // Each Layer III frame has at most 1152 decoded samples (576 for
        // MPEG-2/2.5). Allow 150ms for encoder padding and duration rounding.

        if ($duration > 0 && $duration > ($frames * 1152) / $sampleRate + 0.15)
        {

            return "MP3 duration is inconsistent with its available audio frames (possibly truncated).";
        }
    }

    if ($mime === "video/webm")
    {
        foreach ($streams as [$type, $codec])
        {
            if ( $type === "video" && !in_array($codec, ["vp8", "vp9", "av1"], true) )
            {

                return "Video codec is not a WebM codec.";
            }

            if ( $type === "audio" && !in_array($codec, ["opus", "vorbis"], true) )
            {

                return "Audio codec is not a WebM codec.";
            }
        }
    }

    // ffprobe checks headers and metadata only. Decoding every audio/video
    // stream to EOF catches truncated or corrupt data with plausible headers.

    $decode = egfRunMediaCommand(
        [
            EGF_FFMPEG_BINARY,
            "-hide_banner",
            "-nostdin",
            "-v",
            "error",
            "-xerror",
            "-err_detect",
            "explode",
            "-threads",
            "1",
            "-protocol_whitelist",
            "file,pipe",
            "-i",
            $path,
            "-map",
            "0:a?",
            "-map",
            "0:V?",
            "-progress",
            "pipe:1",
            "-nostats",
            "-f",
            "null",
            "-",
        ],
        EGF_MEDIA_DECODE_TIMEOUT_SECONDS,
        true,
        $deadline,
    );

    if ($decode["unavailable"])
    {

        return new EgfLimit("Verification unavailable: ffmpeg could not be executed.", "egf_media_checks");
    }

    if ( !($decode["ok"] ?? false) )
    {
        if (
            preg_match(
                "/(?:decoder .*not found|unknown decoder|no decoder|decoding requested, but no decoder)/i",
                $decode["stderr"],
            )
        )
        {

            return new EgfLimit(
                "Verification unavailable: decoder missing in this FFmpeg build.",
                "egf_media_checks",
            );
        }

        return !empty($decode["timed_out"])
            ? new EgfLimit("Verification unavailable: media decoding timed out.", "media")
            : "Media could not be fully decoded by ffmpeg.";
    }

    if ($mime === "video/webm")
    {
        // Some Matroska demuxer errors do not cause a non-zero FFmpeg exit code.

        if (stripos($decode["stderr"], "File ended prematurely") !== false)
        {

            return "WebM data ends prematurely (truncated container).";
        }

        $declaredDuration = $metadata["format"]["duration"] ?? null;
        $decodedEnd       = egfDecodedMediaEndSeconds($decode["output"]);

        if ( !is_numeric($declaredDuration) )
        {
            // Segment duration is optional in WebM. The complete decode already succeeded.

            return null;
        }

        if ($decodedEnd === null)
        {

            return new EgfLimit(
                "Verification unavailable: no decoded timestamp for the WebM duration check.",
                "egf_media_checks",
            );
        }

        $declaredSeconds = (float) $declaredDuration;

        // Allow normal timestamp/encoder rounding, but detect missing tail frames.

        $tolerance       = max( 0.15, min(1.0, 0.02 * $declaredSeconds) );

        if ($decodedEnd + $tolerance < $declaredSeconds)
        {

            return "WebM decoded duration is shorter than its advertised duration (possibly truncated).";
        }
    }

    return null;
}

function egfDecodedIssue(string $entry, string $mime, string|EgfLimit $problem): string|EgfLimit
{

    return egfContext($problem, $entry . " (" . $mime . ")");
}

/** Stream ZIP resource to a private temp file and cache results per live archive. */

function egfCheckDecodedZipMedia(ZipArchive $zip, string $entry, string $mime, array &$errors): void
{
    // WeakMap binds the cache to the ZipArchive object itself. Object ID reuse
    // cannot cause results from a previous archive to be silently reused.

    static $checkedByArchive = null;

    if ($checkedByArchive === null)
    {
        $checkedByArchive = new WeakMap();
    }

    $checked = $checkedByArchive[$zip] ?? null;

    if ( !($checked instanceof ArrayObject) )
    {
        $checked                = new ArrayObject();
        $checkedByArchive[$zip] = $checked;
    }

    $key = $entry . "\0" . $mime;

    if ( !$checked->offsetExists("@budget_start") )
    {
        $checked["@budget_start"] = microtime(true);
        $checked["@budget_count"] = 0;
    }

    if ( $checked->offsetExists($key) )
    {
        if ($checked[$key] !== null)
        {
            egfIssue( $errors, egfDecodedIssue($entry, $mime, $checked[$key]) );
        }

        return;
    }

    if (
        microtime(true) - $checked["@budget_start"] > EGF_MEDIA_TOTAL_BUDGET_SECONDS ||
        $checked["@budget_count"] >= EGF_MEDIA_MAX_DECODED_RESOURCES
    )
    {
        $checked[$key] = new EgfLimit(
            "Verification unavailable: package media-decoding budget exceeded.",
            "egf_media_checks",
        );
        egfIssue( $errors, egfDecodedIssue($entry, $mime, $checked[$key]) );

        return;
    }

    $checked["@budget_count"]++;
    $checked[$key] = new EgfLimit(
        "Verification unavailable: media inspection did not finish.",
        "egf_media_checks",
    );
    $source        = $zip->getStream($entry);

    if ( !is_resource($source) )
    {
        $checked[$key] = new EgfLimit("Media resource could not be streamed from the archive.", "zip_read");
        egfIssue( $errors, egfDecodedIssue($entry, $mime, $checked[$key]) );

        return;
    }

    $tmp = @tempnam(sys_get_temp_dir(), "egf_media_");

    if ($tmp === false)
    {
        fclose($source);
        $checked[$key] = new EgfLimit(
            "Verification unavailable: no temporary storage for media verification.",
            "egf_media_checks",
        );
        egfIssue( $errors, egfDecodedIssue($entry, $mime, $checked[$key]) );

        return;
    }

    try
    {
        $output = @fopen($tmp, "wb");

        if ($output === false)
        {
            $checked[$key] = new EgfLimit(
                "Verification unavailable: cannot write temporary media file.",
                "egf_media_checks",
            );
            egfIssue( $errors, egfDecodedIssue($entry, $mime, $checked[$key]) );

            return;
        }

        $bytes  = 0;
        $failed = false;

        while ( !feof($source) )
        {
            if (microtime(true) >= $checked["@budget_start"] + EGF_MEDIA_TOTAL_BUDGET_SECONDS)
            {
                $failed = true;

                break;
            }

            $data = fread($source, 65536);

            if ( $data === false || ( $data === "" && !feof($source) ) )
            {
                $failed = true;

                break;
            }

            $bytes += strlen($data);

            if ( $bytes > MAX_EGF_RESOURCE_BYTES || fwrite($output, $data) !== strlen($data) )
            {
                $failed = true;

                break;
            }
        }

        fclose($output);

        if ($failed || $bytes === 0)
        {
            $checked[$key] =
                $bytes > MAX_EGF_RESOURCE_BYTES
                    ? new EgfLimit(
                        "Verification unavailable: media exceeds the extraction size limit.",
                        "media",
                    )
                    : new EgfLimit(
                        "Verification unavailable: media could not be completely extracted to temporary storage.",
                        "media",
                    );
        }

        else
        {
            $deadline      = $checked["@budget_start"] + EGF_MEDIA_TOTAL_BUDGET_SECONDS;
            $checked[$key] = egfInspectDecodedMediaFile($tmp, $mime, $deadline);
        }

        if ($checked[$key] !== null)
        {
            egfIssue( $errors, egfDecodedIssue($entry, $mime, $checked[$key]) );
        }
    }

    finally
    {
        fclose($source);
        @unlink($tmp);
    }
}
