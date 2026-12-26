<?php

declare(strict_types=1);

/**
 * Deep package checks. The media layer handles external decoders.
 * This layer validates resource structure and text encoding; it cannot prove that
 * a particular browser supports every audio/video codec inside the package.
 * See https://www.egf-format.org/specifications/1.1.1/ (sections 4, 9, 12).
 */

require_once __DIR__ . "/egf_extras.php";

/** Extensions commonly used for text-based resources, beyond EGF's .xml/.txt. */

function egfIsTextResourceName(string $name): bool
{
    if ( egfHasXmlExtension($name) )
    {

        return true;
    }

    return in_array(
        strtolower( pathinfo($name, PATHINFO_EXTENSION) ),
        [
            "txt",
            "csv",
            "tsv",
            "json",
            "html",
            "htm",
            "css",
            "js",
            "mjs",
            "md",
            "markdown",
            "yaml",
            "yml",
            "ini",
            "vtt",
            "srt",
            "properties",
            "log",
        ],
        true,
    );
}

/** Best-effort recognition of text with non-standard file extensions. */

function egfLooksLikeText(ZipArchive $zip, int $index, string $name): bool
{
    if ( egfIsTextResourceName($name) )
    {

        return true;
    }

    if ( !class_exists("finfo") )
    {

        return false;
    }

    $sample = $zip->getFromIndex($index, 16384);

    if (!is_string($sample) || $sample === "")
    {

        return false;
    }

    $mime = ( new finfo(FILEINFO_MIME_TYPE) )->buffer($sample);

    return is_string($mime) &&
        ( str_starts_with($mime, "text/") ||
            in_array($mime, ["application/json", "application/xml", "application/javascript"], true) );
}

/**
 * Recognize common binary envelopes without trusting filename extensions.
 * This is not an EGF MIME whitelist: additional, unreferenced resources are
 * allowed, but unknown binary formats cannot silently prove text compliance.
 */

function egfLooksLikeKnownBinary(string $sample): bool
{
    if ($sample === "")
    {

        return false;
    }

    return str_starts_with($sample, "\x89PNG\r\n\x1a\n") ||
        str_starts_with($sample, "\xff\xd8\xff") ||
        str_starts_with($sample, "GIF87a") ||
        str_starts_with($sample, "GIF89a") ||
        (strlen($sample) >= 26 && str_starts_with($sample, "BM") && substr($sample, 6, 4) === "\0\0\0\0") ||
        str_starts_with($sample, "II*" . "\x00") ||
        str_starts_with($sample, "MM" . "\x00" . "*") ||
        ( str_starts_with($sample, "RIFF") &&
            in_array(substr($sample, 8, 4), ["WAVE", "AVI ", "WEBP"], true) ) ||
        str_starts_with($sample, "OggS") ||
        str_starts_with($sample, "fLaC") ||
        str_starts_with($sample, "%PDF-") ||
        str_starts_with($sample, "\x1a\x45\xdf\xa3") ||
        str_starts_with($sample, "\x1f\x8b") ||
        str_starts_with($sample, "PK" . "\x03\x04") ||
        str_starts_with($sample, "ID3") ||
        (strlen($sample) >= 4 && ord($sample[0]) === 255 && (ord($sample[1]) & 224) === 224) ||
        (strlen($sample) >= 8 && substr($sample, 4, 4) === "ftyp") ||
        str_starts_with($sample, "wOFF") ||
        str_starts_with($sample, "wOF2") ||
        str_starts_with($sample, "OTTO") ||
        str_starts_with($sample, "\x00\x01\x00\x00");
}

/**
 * Classify the bytes of EVERY ZIP entry rather than only *.xml / *.txt.
 * A three-way result is deliberate: opaque data must not be declared
 * compliant when it could instead be an incorrectly encoded text resource.
 *
 * @return string 'text', 'binary' or 'ambiguous'
 */

function egfClassifyResource(string $name, string $sample, string $declaredMime = ""): string
{
    $declaredMime = strtolower($declaredMime);

    if (
        in_array($declaredMime, ["application/xml", "application/json", "application/javascript"], true) ||
        str_ends_with($declaredMime, "+xml") ||
        str_ends_with($declaredMime, "+json") ||
        str_starts_with($declaredMime, "text/")
    )
    {

        return "text";
    }

    if (
        in_array(
            $declaredMime,
            ["image/png", "image/jpeg", "audio/wav", "audio/ogg", "audio/mpeg", "video/mp4", "video/webm"],
            true,
        )
    )
    {

        return "binary";
    }

    if ( $name === "mimetype" || egfIsTextResourceName($name) || egfHasXmlProlog($sample) )
    {

        return "text";
    }

    if (
        str_starts_with($sample, "\xef\xbb\xbf") ||
        str_starts_with($sample, "\xff\xfe") ||
        str_starts_with($sample, "\xfe\xff") ||
        str_starts_with($sample, "\x00\x00\xfe\xff")
    )
    {

        return "text";
    }

    if ( egfLooksLikeKnownBinary($sample) )
    {

        return "binary";
    }

    if ($sample === "")
    {

        return "ambiguous";
    }

    // Appearance alone does not establish that opaque bytes are a text resource.

    return "ambiguous";
}

/** Read exactly N bytes from a decompressed ZIP stream, without allocating arbitrary sizes. */

function egfReadExact($stream, int $count): ?string
{
    $out = "";

    while (strlen($out) < $count)
    {
        $part = fread( $stream, $count - strlen($out) );

        if (!is_string($part) || $part === "")
        {

            return null;
        }

        $out .= $part;
    }

    return $out;
}

require_once __DIR__ . "/egf_palette.php";

/** Consume an inflated PNG scanline stream without buffering the full image. */

function egfPngConsumeInflated(
    string $block,
    array $lines,
    int &$row,
    int &$remaining,
    bool &$filterExpected,
    ?EgfIndexedRows $indexed = null,
): ?string
{
    $length   = strlen($block);
    $position = 0;

    while ($position < $length)
    {
        if ( !isset($lines[$row]) )
        {

            return "PNG contains extra decompressed image data.";
        }

        if ($filterExpected)
        {
            if (ord($block[$position]) > 4)
            {

                return "Invalid PNG scanline filter value.";
            }

            $indexed?->start( $row, ord($block[$position]) );
            $position++;
            $filterExpected = false;
            $remaining      = $lines[$row] - 1;

            if ($remaining === 0)
            {
                $row++;
                $filterExpected = true;
            }

            continue;
        }

        $skip = min($remaining, $length - $position);

        if ( $indexed !== null && !$indexed->feed(substr($block, $position, $skip), $remaining === $skip) )
        {

            return "PNG pixel index exceeds the PLTE palette.";
        }

        $position += $skip;
        $remaining -= $skip;

        if ($remaining === 0)
        {
            $row++;
            $filterExpected = true;
        }
    }

    return null;
}

/** Stream and check the PNG chunks, ordering, CRCs and compressed pixel data. */

function egfInspectPng(ZipArchive $zip, string $path): string|EgfLimit|null
{
    $stream = $zip->getStream($path);

    if ($stream === false)
    {

        return new EgfLimit("Cannot read PNG stream.", "zip_read");
    }

    try
    {
        $header = egfReadExact($stream, 8);

        if ($header !== "\x89PNG\r\n\x1a\n")
        {

            return "PNG signature is invalid.";
        }

        $hasImage          = false;
        $hasHeader         = false;
        $hasEnd            = false;
        $chunkIndex        = 0;
        $hasPalette        = false;
        $paletteNeeded     = false;
        $finishedImageData = false;
        $zlib              = null;
        $zlibEnded         = false;
        $zlibInputBytes    = 0;
        $rowLengths        = [];
        $indexed           = null;
        $transparency      = false;
        $row               = 0;
        $rowRemaining      = 0;
        $filterExpected    = true;

        while ( !feof($stream) )
        {
            $chunkHeader = egfReadExact($stream, 8);

            if ($chunkHeader === null)
            {

                return "PNG is missing its IEND chunk or is truncated.";
            }

            $chunkLength = unpack( "N", substr($chunkHeader, 0, 4) )[1];
            $chunkType   = substr($chunkHeader, 4, 4);

            if ( $chunkLength > MAX_EGF_RESOURCE_BYTES || !preg_match("/^[A-Za-z]{4}$/D", $chunkType) )
            {

                return "Invalid PNG chunk header.";
            }

            if ( $chunkIndex === 0 && ($chunkType !== "IHDR" || $chunkLength !== 13) )
            {

                return "PNG must begin with a 13-byte IHDR chunk.";
            }

            $crc = hash_init("crc32b");
            hash_update($crc, $chunkType);
            $remaining = $chunkLength;
            $ihdr      = "";

            if ($hasImage && $chunkType !== "IDAT" && $chunkType !== "IEND")
            {
                $finishedImageData = true;
            }

            if ($chunkType === "IDAT" && $finishedImageData)
            {

                return "PNG IDAT chunks must be consecutive.";
            }

            while ($remaining > 0)
            {
                $part = egfReadExact( $stream, min($chunkType === "IDAT" ? 4096 : 65536, $remaining) );

                if ($part === null)
                {

                    return "Truncated PNG chunk.";
                }

                if ($chunkType === "IHDR" && !$hasHeader)
                {
                    $ihdr .= $part;
                }

                if ($chunkType === "IDAT")
                {
                    if ($zlib === null)
                    {

                        return "PNG IDAT data appears before IHDR.";
                    }

                    if ($zlibEnded)
                    {

                        return "PNG contains compressed data after the end of its image stream.";
                    }

                    $zlibInputBytes += strlen($part);
                    $decompressed = @inflate_add($zlib, $part, ZLIB_NO_FLUSH);

                    if ($decompressed === false)
                    {

                        return "Invalid PNG IDAT zlib data.";
                    }

                    $issue = egfPngConsumeInflated(
                        $decompressed,
                        $rowLengths,
                        $row,
                        $rowRemaining,
                        $filterExpected,
                        $indexed,
                    );

                    if ($issue !== null)
                    {

                        return $issue;
                    }

                    $zlibEnded = defined("ZLIB_STREAM_END") && inflate_get_status($zlib) === ZLIB_STREAM_END;

                    if (
                        $zlibEnded &&
                        function_exists("inflate_get_read_len") &&
                        inflate_get_read_len($zlib) !== $zlibInputBytes
                    )
                    {

                        return "PNG IDAT contains trailing compressed data.";
                    }
                }

                hash_update($crc, $part);
                $remaining -= strlen($part);
            }

            $expectedCrc = egfReadExact($stream, 4);

            if ( $expectedCrc === null || bin2hex($expectedCrc) !== hash_final($crc) )
            {

                return "PNG chunk checksum (CRC) is invalid.";
            }

            if ($chunkType === "IHDR")
            {
                if ($hasHeader)
                {

                    return "Duplicate PNG IHDR chunk.";
                }

                $hasHeader = true;
                $attrs     = unpack("Nwidth/Nheight/Cdepth/Ccolor/Ccompression/Cfilter/Cinterlace", $ihdr);

                if (
                    $attrs["width"] < 1 ||
                    $attrs["height"] < 1 ||
                    $attrs["compression"] !== 0 ||
                    $attrs["filter"] !== 0 ||
                    !in_array($attrs["interlace"], [0, 1], true) ||
                    !in_array($attrs["color"], [0, 2, 3, 4, 6], true)
                )
                {

                    return "PNG IHDR has invalid dimensions or encoding parameters.";
                }

                // Bounds to avoid unsafe image decoding on the website; operational policy.

                if (
                    $attrs["width"] > 100000 ||
                    $attrs["height"] > 100000 ||
                    $attrs["width"] * $attrs["height"] > 80000000
                )
                {

                    return new EgfLimit(
                        "Safety policy: PNG dimensions exceed the image pixel limit.",
                        "policy",
                    );
                }

                $allowedDepths = [
                    0 => [1, 2, 4, 8, 16],
                    2 => [8, 16],
                    3 => [1, 2, 4, 8],
                    4 => [8, 16],
                    6 => [8, 16],
                ];

                if ( !in_array($attrs["depth"], $allowedDepths[$attrs["color"]], true) )
                {

                    return "Invalid PNG color type / bit depth combination.";
                }

                $paletteNeeded = $attrs["color"] === 3;

                if ($paletteNeeded)
                {
                    $indexed = new EgfIndexedRows($attrs["depth"]);
                }

                if ( !function_exists("inflate_init") )
                {

                    return "PHP zlib is required to validate compressed PNG image data.";
                }

                $zlib = inflate_init(ZLIB_ENCODING_DEFLATE);

                if ($zlib === false)
                {

                    return new EgfLimit("Cannot initialize PNG inflater.", "png_inflater");
                }

                $passes   =
                    $attrs["interlace"] === 0
                        ? [[0, 0, 1, 1]]
                        : [
                            [0, 0, 8, 8],
                            [4, 0, 8, 8],
                            [0, 4, 4, 8],
                            [2, 0, 4, 4],
                            [0, 2, 2, 4],
                            [1, 0, 2, 2],
                            [0, 1, 1, 2],
                        ];
                $channels = [
                    0 => 1,
                    2 => 3,
                    3 => 1,
                    4 => 2,
                    6 => 4
                ][$attrs["color"]];

                foreach ($passes as [$x, $y, $dx, $dy])
                {
                    if ($x >= $attrs["width"] || $y >= $attrs["height"])
                    {

                        continue;
                    }

                    $pw = (int) ceil( ($attrs["width"] - $x) / $dx );
                    $ph = (int) ceil( ($attrs["height"] - $y) / $dy );
                    $indexed?->pass(count($rowLengths), $pw);
                    $scanline = (int) ceil( ($pw * $channels * $attrs["depth"]) / 8 ) + 1;

                    for ($line = 0; $line < $ph; $line++)
                    {
                        $rowLengths[] = $scanline;
                    }
                }
            }

            elseif ($chunkType === "PLTE")
            {
                if ($hasImage)
                {

                    return "PNG palette appears after image data.";
                }

                if ($chunkLength === 0 || $chunkLength > 768 || $chunkLength % 3 !== 0)
                {

                    return "Invalid PNG palette.";
                }

                if ($hasPalette)
                {

                    return "PNG contains duplicate PLTE chunks.";
                }

                if ( $transparency || in_array($attrs["color"], [0, 4], true) )
                {

                    return "PNG PLTE is forbidden here.";
                }

                if ($indexed !== null)
                {
                    $indexed->entries = intdiv($chunkLength, 3);

                    if ($indexed->entries > 1 << $attrs["depth"])
                    {

                        return "PNG PLTE exceeds the indexed bit depth.";
                    }
                }

                $hasPalette = true;
            }

            elseif ($chunkType === "tRNS")
            {
                if (
                    $transparency ||
                    $hasImage ||
                    !match ($attrs["color"])
                    {
                        0       => $chunkLength === 2,
                        2       => $chunkLength === 6,
                        3       => $hasPalette && $chunkLength <= $indexed->entries,
                        default => false,
                    }
                )
                {

                    return "Invalid or misplaced PNG tRNS chunk.";
                }

                $transparency = true;
            }

            elseif ($chunkType === "IDAT")
            {
                if ($paletteNeeded && !$hasPalette)
                {

                    return "Indexed PNG is missing its palette.";
                }

                $hasImage = true;
            }

            elseif ($chunkType === "IEND")
            {
                if ($chunkLength !== 0 || !$hasImage)
                {

                    return "Invalid PNG IEND or missing IDAT.";
                }

                if ($zlib === null)
                {

                    return "Missing PNG decompressor.";
                }

                $final = $zlibEnded ? "" : @inflate_add($zlib, "", ZLIB_FINISH);

                if ($final === false)
                {

                    return "PNG IDAT stream cannot be finalized.";
                }

                $issue = egfPngConsumeInflated(
                    $final,
                    $rowLengths,
                    $row,
                    $rowRemaining,
                    $filterExpected,
                    $indexed,
                );

                if ($issue !== null)
                {

                    return $issue;
                }

                if ($row !== count($rowLengths) || !$filterExpected)
                {

                    return "PNG contains incomplete decompressed image data.";
                }

                if (
                    !$zlibEnded &&
                    defined("ZLIB_STREAM_END") &&
                    inflate_get_status($zlib) !== ZLIB_STREAM_END
                )
                {

                    return "PNG compressed pixel stream is not complete.";
                }

                $hasEnd = true;

                if (fread($stream, 1) !== "")
                {

                    return "PNG contains trailing data after IEND.";
                }

                break;
            }

            elseif (
                $chunkType[0] >= "A" &&
                $chunkType[0] <= "Z" &&
                !in_array($chunkType, ["IHDR", "PLTE", "IDAT", "IEND"], true)
            )
            {
                // PNG critical chunks unknown to this implementation are invalid.

                return "Unknown PNG critical chunk: " . $chunkType;
            }

            $chunkIndex++;

            if ($chunkIndex > 200000)
            {

                return new EgfLimit("Safety policy: PNG has an excessive number of chunks.", "policy");
            }
        }

        return $hasEnd ? null : "PNG is missing the final IEND chunk.";
    }

    finally
    {
        fclose($stream);
    }
}

/** Verify a WAVE RIFF container, chunk boundaries and playable essentials. */

function egfInspectWav(ZipArchive $zip, string $path): string|EgfLimit|null
{
    $stat   = $zip->statName($path);
    $stream = $zip->getStream($path);

    if (!is_array($stat) || $stream === false)
    {

        return new EgfLimit("Cannot read WAV stream.", "zip_read");
    }

    try
    {
        $total  = (int) $stat["size"];
        $header = egfReadExact($stream, 12);

        if ($header === null || substr($header, 0, 4) !== "RIFF" || substr($header, 8, 4) !== "WAVE")
        {

            return "Invalid WAVE RIFF header.";
        }

        $riffLength = unpack( "V", substr($header, 4, 4) )[1];

        if ($riffLength < 4 || $riffLength !== $total - 8)
        {

            return "WAVE RIFF declared length does not match resource length.";
        }

        $left     = $total - 12;
        $hasFmt   = false;
        $hasAudio = false;

        while ($left > 0)
        {
            if ($left < 8)
            {

                return "Truncated WAVE chunk header.";
            }

            $chunk = egfReadExact($stream, 8);

            if ($chunk === null)
            {

                return "Truncated WAVE chunk header.";
            }

            $name   = substr($chunk, 0, 4);
            $length = unpack( "V", substr($chunk, 4, 4) )[1];
            $left -= 8;
            $paddedLength = $length + ($length % 2);

            if ($paddedLength > $left)
            {

                return "WAVE chunk extends beyond end of file.";
            }

            if ($name === "fmt ")
            {
                if ($hasFmt)
                {

                    return "Duplicate WAVE fmt chunk.";
                }

                if ($length < 16)
                {

                    return "WAVE fmt chunk is too short.";
                }

                $fmt = egfReadExact($stream, 16);

                if ($fmt === null)
                {

                    return "WAVE fmt chunk is truncated.";
                }

                $fields = unpack("vformat/vchannels/Vrate/VbyteRate/vblockAlign/vbits", $fmt);

                if (
                    $fields["format"] === 0 ||
                    $fields["channels"] === 0 ||
                    $fields["rate"] === 0 ||
                    $fields["byteRate"] === 0 ||
                    $fields["blockAlign"] === 0
                )
                {

                    return "Invalid WAVE audio parameters.";
                }

                $hasFmt = true;
                $skip   = $paddedLength - 16;
            }

            else
            {
                if ($name === "data" && $length > 0)
                {
                    $hasAudio = true;
                }

                $skip = $paddedLength;
            }

            while ($skip > 0)
            {
                $read = egfReadExact( $stream, min(65536, $skip) );

                if ($read === null)
                {

                    return "Truncated WAVE chunk content.";
                }

                $skip -= strlen($read);
            }

            $left -= $paddedLength;
        }

        if (!$hasFmt || !$hasAudio)
        {

            return "WAVE requires a fmt chunk and non-empty data chunk.";
        }

        return null;
    }

    finally
    {
        fclose($stream);
    }
}

/** Buffered byte reader for streaming JPEG marker validation. */

final class EgfJpegStreamReader
{
    private string $buffer = "";
    private int $position  = 0;

    public function __construct(private $stream)
    {
    }

    public function byte(): ?int
    {
        if ( $this->position >= strlen($this->buffer) )
        {
            $data = fread($this->stream, 65536);

            if (!is_string($data) || $data === "")
            {

                return null;
            }

            $this->buffer   = $data;
            $this->position = 0;
        }

        return ord($this->buffer[$this->position++]);
    }

    public function skip(int $count): bool
    {
        while ($count > 0)
        {
            $available = strlen($this->buffer) - $this->position;

            if ($available === 0)
            {
                if ($this->byte() === null)
                {

                    return false;
                }

                $this->position--; // unread the first byte of the next buffer
                $available = strlen($this->buffer) - $this->position;
            }

            $take = min($count, $available);
            $count -= $take;
            $this->position += $take;
        }

        return true;
    }

    /** Find the next FF marker while inside entropy-coded scan data. */

    public function nextEntropyMarker(): ?int
    {
        while (true)
        {
            if ( $this->position >= strlen($this->buffer) )
            {
                if ($this->byte() === null)
                {

                    return null;
                }

                $this->position--;
            }

            $found = strpos($this->buffer, "\xff", $this->position);

            if ($found === false)
            {
                $this->position = strlen($this->buffer);

                continue;
            }

            $this->position = $found + 1;
            $next           = $this->byte();

            if ($next === null)
            {

                return null;
            }

            while ($next === 255)
            {
                $next = $this->byte();

                if ($next === null)
                {

                    return null;
                }
            }

            if ( $next === 0 || ($next >= 0xd0 && $next <= 0xd7) )
            {

                continue;
            }

            return $next;
        }
    }
}

/** Check structural JPEG segments and all scans without buffering the image. */

function egfInspectJpeg(ZipArchive $zip, string $path): string|EgfLimit|null
{
    $stream = $zip->getStream($path);

    if ($stream === false)
    {

        return new EgfLimit("Cannot read JPEG stream.", "zip_read");
    }

    try
    {
        $read = new EgfJpegStreamReader($stream);

        if ($read->byte() !== 255 || $read->byte() !== 0xd8)
        {

            return "JPEG start-of-image marker is missing.";
        }

        $hasFrame    = false;
        $hasScan     = false;
        $insideScan  = false;
        $marker      = null;
        $markerCount = 0;

        while (true)
        {
            if (++$markerCount > 200000)
            {

                return new EgfLimit("Safety policy: too many JPEG markers.", "policy");
            }

            if ($insideScan)
            {
                $marker     = $read->nextEntropyMarker();
                $insideScan = false;
            }

            else
            {
                if ($read->byte() !== 255)
                {

                    return "Invalid JPEG marker boundary.";
                }

                $marker = $read->byte();

                while ($marker === 255)
                {
                    $marker = $read->byte();
                }
            }

            if ($marker === null)
            {

                return "JPEG is truncated or missing its EOI marker.";
            }

            if ($marker === 0xd9)
            {
                if (!$hasFrame || !$hasScan)
                {

                    return "JPEG is missing its image frame or scan.";
                }

                if ($read->byte() !== null)
                {

                    return "JPEG contains data after the EOI marker.";
                }

                return null;
            }

            if ( $marker === 0xd8 || $marker === 0x00 || ($marker >= 0xd0 && $marker <= 0xd7) )
            {

                return "Unexpected JPEG marker.";
            }

            if ($marker === 0x01)
            {
                // TEM standalone marker

                continue;
            }

            $hi = $read->byte();
            $lo = $read->byte();

            if ($hi === null || $lo === null)
            {

                return "Truncated JPEG segment length.";
            }

            $length = ($hi << 8) | $lo;

            if ($length < 2)
            {

                return "Invalid JPEG segment length.";
            }

            $payload = $length - 2;
            $isSof   = in_array(
                $marker,
                [0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf],
                true,
            );

            if ($isSof)
            {
                if ($payload < 6)
                {

                    return "Truncated JPEG frame header.";
                }

                $precision  = $read->byte();
                $h1         = $read->byte();
                $h2         = $read->byte();
                $w1         = $read->byte();
                $w2         = $read->byte();
                $components = $read->byte();

                if (
                    $precision === null ||
                    $components === null ||
                    $h1 === null ||
                    $h2 === null ||
                    $w1 === null ||
                    $w2 === null ||
                    ( ($w1 << 8) | $w2 ) < 1 ||
                    ( ($h1 << 8) | $h2 ) < 1 ||
                    $components < 1
                )
                {

                    return "Invalid JPEG frame dimensions/components.";
                }

                if ( ( ($w1 << 8) | $w2 ) * ( ($h1 << 8) | $h2 ) > 80000000 )
                {

                    return new EgfLimit("Safety policy: JPEG dimensions exceed the pixel limit.", "policy");
                }

                $hasFrame = true;
                $payload -= 6;
            }

            if ( !$read->skip($payload) )
            {

                return "Truncated JPEG segment payload.";
            }

            if ($marker === 0xda)
            {
                if (!$hasFrame)
                {

                    return "JPEG scan appears before its frame header.";
                }

                $hasScan    = true;
                $insideScan = true;
            }
        }
    }

    finally
    {
        fclose($stream);
    }
}

/** Collect references from an XML tree without treating unknown extra tags as invalid. */

function egfDeepFindReferences(SimpleXMLElement $node, string $base): Generator
{
    // Use MIME essence for dispatch. Individual roles retain their literal MIME constraints.

    $type = strtolower( trim(explode(";", (string) $node["media-type"], 2)[0]) );

    foreach (["href", "full-path"] as $name)
    {
        if ( !isset($node[$name]) )
        {

            continue;
        }

        $value = (string) $node[$name];
        $path  = $name === "href" ? resolveZipRelativePath($base, $value) : normalizeZipInternalPath($value);

        if ($path !== null)
        {
            yield [$path, $type];
        }
    }

    foreach (egfAllXmlChildren($node) as $child)
    {
        yield from egfDeepFindReferences($child, $base);
    }
}

/** Additional checks that are independent of the form or the browser reader. */

function egfDeepPackageChecks(
    ZipArchive $zip,
    SimpleXMLElement $core,
    string $corePath,
    string $version,
    array &$errors,
    ?SimpleXMLElement $container = null,
    ?EgfReview $review           = null,
): void
{
    $reachable = [
        $corePath                => true,
        "mimetype"               => true,
        "META-INF/container.xml" => true
    ];
    $seenXml   = [$corePath => true];

    // Queue paths only, so siblings do not retain multiple parsed XML trees.

    $queue     = [$corePath];

    if ($container !== null)
    {
        $seenXml["META-INF/container.xml"] = true;
        $queue[]                           = "META-INF/container.xml";
    }

    $mediaChecked = [];
    $declaredMime = [];
    $xmlProbes    = [];
    $limit        = MAX_EGF_SCENE_XML_BYTES;

    // Process all XML resources referenced by the core or by another XML resource.

    $cursor   = $nextCandidate = 0;
    $extraXml = [];

    // Drain every mandatory link before trying an isolated XML document.
    // A parse error in a spare file is advisory. If a link to it is found
    // later, the document will be checked afresh as a required resource.

    while (true)
    {
        $optional = $cursor >= count($queue);

        if ($optional)
        {
            $fromCore ??= $reachable;
            $basePath = null;

            while ($nextCandidate < $zip->numFiles)
            {
                $idx       = $nextCandidate++;
                $candidate = $zip->getNameIndex($idx);

                if (
                    !is_string($candidate) ||
                    str_ends_with($candidate, "/") ||
                    isset($reachable[$candidate]) ||
                    isset($seenXml[$candidate])
                )
                {

                    continue;
                }

                if ( egfProbeZipXml($zip, $idx, $candidate, true) )
                {
                    $basePath = $candidate;

                    break;
                }
            }

            if ($basePath === null)
            {

                break;
            }
        }

        else
        {
            $basePath = $queue[$cursor++];
        }

        if ($basePath === $corePath)
        {
            $xml = $core;
        }

        elseif ($basePath === "META-INF/container.xml" && $container !== null)
        {
            $xml = $container;
        }

        else
        {
            $local   = [];
            $content = getZipEntryContents($zip, $basePath, $limit);

            if ($content === null)
            {
                $local[] = new EgfLimit(
                    "XML file cannot be read within the inspection limit: " . $basePath,
                    "xml_read",
                );
                $xml     = false;
            }

            else
            {
                $xml = egfParsePackageXml($content, $basePath, $version === "1.1", $local);
                unset($content);
            }

            if ($optional)
            {
                $extraXml[$basePath] = $local[0] ?? null;
            }

            else
            {
                foreach ($local as $finding)
                {
                    egfIssue($errors, $finding);
                }
            }

            if ($xml === false)
            {

                continue;
            }

            $seenXml[$basePath] = true;
        }

        // EGF §4 and §12.1 apply to href in *any* identified XML file.

        egfCheckXmlPaths($zip, $xml, $basePath, $errors);

        foreach (egfDeepFindReferences($xml, $basePath) as [$path, $mime])
        {
            if ($mime !== "")
            {
                $declaredMime[$path] = $mime;
            }

            $index = $zip->locateName($path);

            if ($index === false)
            {
                // Already diagnosed by the base validator.

                continue;
            }

            $reachable[$path] = true;

            $isXml = egfIsXmlMime($mime);

            if ( $mime === "" && !isset($seenXml[$path]) && !isset($declaredMime[$path]) )
            {
                $xmlProbes[$index] ??= egfProbeZipXml($zip, $index, $path);
                $isXml               = $xmlProbes[$index];
            }

            if ( $isXml && !isset($seenXml[$path]) )
            {
                $seenXml[$path] = true;
                $queue[]        = $path;
            }

            if (str_starts_with($mime, "text/") && !$isXml && $version === "1.1")
            {
                egfCheckResourceHeader($zip, $path, "text/plain", $errors);
            }

            if (
                in_array(
                    $mime,
                    ["audio/mpeg", "audio/ogg", "video/mp4", "video/webm", "audio/wav", "image/jpeg"],
                    true,
                )
            )
            {
                // Covers resources referenced only from nested XML files.

                egfCheckResourceHeader($zip, $path, $mime, $errors);
            }

            if ( !in_array($mime, ["image/png", "image/jpeg", "audio/wav"], true) )
            {

                continue;
            }

            $key = $mime . "\0" . $path;

            if ( isset($mediaChecked[$key]) )
            {

                continue;
            }

            $mediaChecked[$key] = true;
            $problem            = match ($mime)
            {
                "image/png"  => egfInspectPng($zip, $path),
                "image/jpeg" => egfInspectJpeg($zip, $path),
                "audio/wav"  => egfInspectWav($zip, $path),
                default      => null,
            };

            if ($problem !== null)
            {
                egfIssue( $errors, egfContext($problem, $path . " (" . $mime . ")") );
            }
        }
    }

    // EGF 1.1 §4: all text resources, even unreferenced or extensionless,
    // must be UTF-8. An opaque untyped resource cannot establish compliance;
    // report INCOMPLETE rather than incorrectly certifying it as VALID.

    for ($i = 0; $i < $zip->numFiles; $i++)
    {
        $name = $zip->getNameIndex($i);

        if ( !is_string($name) || str_ends_with($name, "/") )
        {

            continue;
        }

        $unreferenced = !isset($reachable[$name]);

        if (!$unreferenced && !isset($fromCore[$name]) && $review !== null)
        {
            $review->note(
                "detached_reference",
                $name . ": linked only from XML outside the main document tree.",
                "info",
            );
            ++$review->detachedCount;
        }

        if ($version !== "1.1" && !$unreferenced)
        {

            continue;
        }

        $sample = $zip->getFromIndex($i, 16384);

        if ( !is_string($sample) )
        {
            egfIssue(
                $errors,
                new EgfLimit(
                    "Verification unavailable: cannot classify ZIP resource: " . $name,
                    "egf_deep_checks",
                ),
            );

            continue;
        }

        $classification = egfClassifyResource($name, $sample, $declaredMime[$name] ?? "");

        if ($unreferenced && $review !== null)
        {
            egfReviewExtra(
                $zip,
                $i,
                $name,
                $sample,
                $classification,
                $review,
                $extraXml[$name] ?? null,
                array_key_exists($name, $extraXml),
            );
        }

        if ($version !== "1.1" || $classification === "binary")
        {

            continue;
        }

        if ($classification === "ambiguous")
        {
            $stat  = $zip->statIndex($i);
            $bytes = is_array($stat) && $stat["size"] <= MAX_EGF_TEXT_BYTES ? $zip->getFromIndex($i) : false;

            if (!is_string($bytes) || strlen($bytes) !== $stat["size"] || preg_match("//u", $bytes) !== 1)
            {
                egfIssue(
                    $errors,
                    new EgfLimit(
                        "Verification unavailable: cannot classify untyped ZIP resource as text or binary: " .
                            $name .
                            ". Check the resource type. Supply a media-type on its reference or remove it if unused.",
                        "ambiguous_resource",
                    ),
                );
            }

            continue;
        }

        $maxBytes =
            strtolower( pathinfo($name, PATHINFO_EXTENSION) ) === "xml"
                ? MAX_CORE_XML_BYTES
                : MAX_EGF_TEXT_BYTES;
        egfCheckZipTextResourceUtf8($zip, $i, $name, $maxBytes, $errors);
    }
}
