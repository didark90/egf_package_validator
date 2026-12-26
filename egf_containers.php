<?php

declare(strict_types=1);

/** ISO BMFF: the demuxer name from ffprobe is shared by MOV, 3GP and MP4. */

function egfMp4Brands(string $path): string|EgfLimit|null
{
    $file = @fopen($path, "rb");

    if (!$file)
    {

        return new EgfLimit("Cannot inspect the MP4 container.", "media_read");
    }

    try
    {
        $length = filesize($path);
        $offset = 0;

        for ($count = 0; $count < 512 && $offset < $length; $count++)
        {
            if ( fseek($file, $offset) !== 0 || !is_string( $head = egfReadExact($file, 8) ) )
            {

                return "Truncated ISO BMFF box.";
            }

            $type   = substr($head, 4);
            $size   = unpack("N", $head)[1];
            $header = 8;

            if ($size === 1)
            {
                $long = egfReadExact($file, 8);

                if ($long === null || substr($long, 0, 4) !== "\0\0\0\0")
                {

                    return "Invalid or truncated large ISO BMFF box.";
                }

                $size   = unpack( "N", substr($long, 4) )[1];
                $header = 16;
            }

            elseif ($size === 0)
            {
                $size = $length - $offset;
            }

            if ($size < $header || $size > $length - $offset)
            {

                return "Invalid ISO BMFF box size.";
            }

            if ($type === "ftyp")
            {
                $bytes = $size - $header;

                if ($bytes < 8 || $bytes % 4 !== 0)
                {

                    return "Invalid MP4 ftyp box.";
                }

                if ($bytes > 65536)
                {

                    return new EgfLimit("Oversized MP4 brand table.", "media_limit");
                }

                $payload = egfReadExact($file, $bytes);

                if ($payload === null)
                {

                    return "Truncated MP4 ftyp box.";
                }

                $brands = str_split(substr($payload, 0, 4) . substr($payload, 8), 4);

                foreach ($brands as $brand)
                {
                    if (
                        preg_match("/^(?:mp4[12]|iso[m2-9]|avc[1-4]|M4V |MSNV|dash|cmf[cs]|F4V )$/D", $brand)
                    )
                    {

                        return null;
                    }
                }

                if ( in_array("qt  ", $brands, true) )
                {

                    return "QuickTime MOV is not video/mp4 (ftyp).";
                }

                if ( preg_match("/^(?:3g|M4A |heic|avif)/D", $brands[0]) )
                {

                    return "No compatible MP4 brand in ftyp.";
                }

                return new EgfLimit("Unrecognized MP4 brands in ftyp.", "mp4_brand");
            }

            $offset += $size;
        }

        return new EgfLimit("No verifiable MP4 ftyp box.", "mp4_brand");
    }

    finally
    {
        fclose($file);
    }
}

/** Decode the complete EBML integer. IDs retain the marker; sizes exclude it. */

function egfEbmlInteger(string $bytes, int &$index, bool $id): ?int
{
    if ( !isset($bytes[$index]) )
    {

        return null;
    }

    $first = ord($bytes[$index++]);

    if ($first === 0)
    {

        return null;
    }

    $mask = 128;
    $n    = 1;

    while ( ($first & $mask) === 0 )
    {
        $mask >>= 1;
        $n++;
    }

    if ( ($id && $n > 4) || $index + $n - 1 > strlen($bytes) )
    {

        return null;
    }

    $value    = $id ? $first : $first & ($mask - 1);
    $reserved = !$id && $value === $mask - 1;

    for ($i = 1; $i < $n; ++$i)
    {
        $next     = ord($bytes[$index++]);
        $reserved = $reserved && $next === 255;

        if ($value > PHP_INT_MAX >> 8)
        {

            return null;
        }

        $value = ($value << 8) | $next;
    }

    return $reserved ? null : $value;
}

function egfWebmDocType(string $path): string|EgfLimit|null
{
    $bytes = @file_get_contents($path, false, null, 0, 1048588);

    if ( !is_string($bytes) )
    {

        return new EgfLimit("Cannot read WebM header.", "media_read");
    }

    $cursor = 0;

    if (
        egfEbmlInteger($bytes, $cursor, true) !== 0x1a45dfa3 ||
        ( $length = egfEbmlInteger($bytes, $cursor, false) ) === null
    )
    {

        return "Invalid EBML header.";
    }

    if ($length > 1048576)
    {

        return new EgfLimit("EBML header exceeds 1 MiB.", "media_limit");
    }

    $end = $cursor + $length;

    if ( $end > strlen($bytes) )
    {

        return "Truncated EBML header.";
    }

    $docType = null;

    while ($cursor < $end)
    {
        $id   = egfEbmlInteger($bytes, $cursor, true);
        $size = egfEbmlInteger($bytes, $cursor, false);

        if ($id === null || $size === null || $size > $end - $cursor)
        {

            return "Invalid EBML header field.";
        }

        if ($id === 0x4282)
        {
            if ($docType !== null || $size > 64)
            {

                return "Invalid or duplicate EBML DocType.";
            }

            $docType = rtrim(substr($bytes, $cursor, $size), "\0");
        }

        $cursor += $size;
    }

    return $docType === "webm" ? null : "Expected WebM DocType in the EBML header.";
}
