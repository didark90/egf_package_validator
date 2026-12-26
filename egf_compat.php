<?php

declare(strict_types=1);

/**
 * Dependency-light, intentionally NON-CERTIFYING EGF inspection.
 * No ZipArchive, SimpleXML, DOM, shell tools or extra packages required.
 * STORED and DEFLATE require only core PHP; DEFLATE additionally needs zlib.
 * This reader is never substituted for the full standards validation.
 */

final class EgfCompatZipReader
{
    private $stream                = null;
    private int $fileSize          = 0;

    /** @var array<string,array> */

    public array $entries          = [];

    /** @var list<string> */

    public array $orderedNames     = [];

    /** @var list<string|EgfLimit> */

    public array $issues           = [];

    /** Header contradictions also apply when libzip can read the central directory. */

    public ?string $headerConflict = null;

    public function close(): void
    {
        if ( is_resource($this->stream) )
        {
            fclose($this->stream);
        }

        $this->stream = null;
    }

    public function __destruct()
    {
        $this->close();
    }

    private function readAt(int $offset, int $size): ?string
    {
        if (
            !is_resource($this->stream) ||
            $offset < 0 ||
            $size < 0 ||
            $offset > $this->fileSize ||
            $size > $this->fileSize - $offset ||
            fseek($this->stream, $offset, SEEK_SET) !== 0
        )
        {

            return null;
        }

        $result = "";

        while (strlen($result) < $size)
        {
            $part = fread( $this->stream, min( 65536, $size - strlen($result) ) );

            if (!is_string($part) || $part === "")
            {

                return null;
            }

            $result .= $part;
        }

        return $result;
    }

    /** Small streams may use ZIP64 local sizes with an ordinary central record.
     * APPNOTE 4.5.3 requires both 64-bit sizes in the local extra field.
     */

    private function localZip64Sizes(array &$local, int $offset): bool
    {
        $raw = $this->readAt($offset, $local["extraSize"]);

        if ($raw === null)
        {

            return false;
        }

        for ($i = 0; $i + 4 <= strlen($raw); $i += $size)
        {
            $header = unpack( "vtag/vsize", substr($raw, $i, 4) );
            $i += 4;
            $size = $header["size"];

            if ($size > strlen($raw) - $i)
            {

                return false;
            }

            if ($header["tag"] === 1)
            {
                if ($size < 16)
                {

                    return false;
                }

                $values = unpack( "Psize/Pcompressed", substr($raw, $i, 16) );

                foreach (["size", "compressed"] as $key)
                {
                    if ($local[$key] !== 0xffffffff && $local[$key] !== $values[$key])
                    {

                        return false;
                    }

                    $local[$key] = $values[$key];
                }

                return true;
            }
        }

        return false;
    }

    public function open(string $path): bool
    {
        $this->stream = @fopen($path, "rb");

        if ($this->stream === false)
        {
            $this->issues[] = new EgfLimit(
                "Verification unavailable: cannot read the uploaded file.",
                "egf_compat",
            );

            return false;
        }

        $size           = fstat($this->stream);
        $this->fileSize = (int) ($size["size"] ?? 0);

        if ($this->fileSize < 22)
        {
            $this->issues[] = "The file is not a valid ZIP archive.";

            return false;
        }

        $tailStart = max(0, $this->fileSize - 22 - 65535);
        $tail      = $this->readAt($tailStart, $this->fileSize - $tailStart);

        if ($tail === null)
        {
            $this->issues[] = new EgfLimit(
                "Verification unavailable: cannot inspect the ZIP directory.",
                "egf_compat",
            );

            return false;
        }

        $position = false;

        for ($p = strlen($tail) - 22; $p >= 0; $p--)
        {
            if (
                substr($tail, $p, 4) === "PK\x05\x06" &&
                $p + 22 + unpack( "v", substr($tail, $p + 20, 2) )[1] === strlen($tail)
            )
            {
                $position = $p;

                break;
            }
        }

        if ($position === false)
        {
            $this->issues[] = "The ZIP end-of-central-directory record is absent or invalid.";

            return false;
        }

        $end = unpack(
            "vdisk/vdirectoryDisk/vdiskEntries/ventries/VdirectorySize/VdirectoryOffset/vcomment",
            substr($tail, $position + 4, 18),
        );

        if ($end["disk"] !== 0 || $end["directoryDisk"] !== 0 || $end["diskEntries"] !== $end["entries"])
        {
            $this->issues[] = new EgfLimit(
                "Verification unavailable: multi-volume ZIP archives are unsupported in compatibility mode.",
                "egf_compat",
            );

            return false;
        }

        if (
            $end["entries"] === 0xffff ||
            $end["directorySize"] === 0xffffffff ||
            $end["directoryOffset"] === 0xffffffff
        )
        {
            $this->issues[] = new EgfLimit(
                "Verification unavailable: ZIP64 archives require the native PHP ZIP extension.",
                "egf_compat",
            );

            return false;
        }

        if ($end["entries"] > MAX_EGF_ARCHIVE_ENTRIES)
        {
            $this->issues[] = new EgfLimit(
                "Safety policy: too many ZIP entries (max " . MAX_EGF_ARCHIVE_ENTRIES . ").",
                "policy",
            );

            return false;
        }

        $offset       = (int) $end["directoryOffset"];
        $endDirectory = $offset + (int) $end["directorySize"];

        if ($offset < 0 || $endDirectory > $tailStart + $position || $endDirectory < $offset)
        {
            $this->issues[] = "The ZIP central directory points outside the archive.";

            return false;
        }

        $totalSize = 0;
        $caseNames = [];
        $ranges    = [];

        for ($i = 0; $i < $end["entries"]; $i++)
        {
            $header = $this->readAt($offset, 46);

            if ($header === null || substr($header, 0, 4) !== "PK\x01\x02")
            {
                $this->issues[] = "The ZIP central directory has an invalid entry.";

                return false;
            }

            $meta       = unpack(
                "vmade/vneeded/vflags/vmethod/vtime/vdate/Vcrc/Vcompressed/Vsize/vnameSize/vextraSize/vcommentSize/vdisk/vinternal/Vexternal/Vlocal",
                substr($header, 4),
            );
            $recordSize = 46 + $meta["nameSize"] + $meta["extraSize"] + $meta["commentSize"];

            if ($offset + $recordSize > $endDirectory)
            {
                $this->issues[] = "The ZIP central directory entry is truncated.";

                return false;
            }

            $name = $this->readAt($offset + 46, $meta["nameSize"]);

            if ($name === null || $name === "")
            {
                $this->issues[] = "The ZIP has an empty or unreadable entry name.";

                return false;
            }

            $offset += $recordSize;

            if ( isset($this->entries[$name]) || isset($caseNames[strtolower( rtrim($name, "/") )]) )
            {
                $this->issues[] = new EgfLimit(
                    "Safety policy: duplicate or case-conflicting ZIP entry: " . $name,
                    "policy",
                );

                return false;
            }

            $caseNames[strtolower( rtrim($name, "/") )] = true;

            if (
                str_contains($name, "\0") ||
                str_contains($name, "\\") ||
                str_starts_with($name, "/") ||
                preg_match("~(^|/)\\.\\.(/|$)|^[A-Za-z]:~", $name) === 1
            )
            {
                $this->issues[] = new EgfLimit("Safety policy: unsafe ZIP path: " . $name, "policy");

                return false;
            }

            if (
                $meta["size"] === 0xffffffff ||
                $meta["compressed"] === 0xffffffff ||
                $meta["local"] === 0xffffffff
            )
            {
                $this->issues[] = new EgfLimit(
                    "Verification unavailable: ZIP64 entries require PHP ZipArchive.",
                    "egf_compat",
                );

                return false;
            }

            if (
                $meta["size"] > MAX_EGF_RESOURCE_BYTES ||
                $totalSize > MAX_EGF_UNCOMPRESSED_BYTES - $meta["size"]
            )
            {
                $this->issues[] = new EgfLimit(
                    "Safety policy: ZIP resource or total uncompressed size limit exceeded.",
                    "policy",
                );

                return false;
            }

            $totalSize += $meta["size"];

            if ( !in_array($meta["method"], [0, 8], true) )
            {
                $this->issues[] =
                    "ZIP compression method is not permitted by EGF (STORED/DEFLATE only): " . $name;

                return false;
            }

            if ( ($meta["flags"] & 1) !== 0 || ($meta["flags"] & 0x40) !== 0 )
            {
                $this->issues[] = new EgfLimit(
                    "Safety policy: encrypted ZIP resource cannot be inspected: " . $name,
                    "policy",
                );

                return false;
            }

            if ($meta["made"] >> 8 === 3 && ( ($meta["external"] >> 16) & 0170000 ) === 0120000)
            {
                $this->issues[] = new EgfLimit("Safety policy: ZIP symbolic link: " . $name, "policy");

                return false;
            }

            $local = $this->readAt( (int) $meta["local"], 30 );

            if ($local === null || substr($local, 0, 4) !== "PK\x03\x04")
            {
                $this->issues[] = $this->headerConflict = "Invalid ZIP local entry header: " . $name;

                return false;
            }

            $localMeta = unpack(
                "vneeded/vflags/vmethod/vtime/vdate/Vcrc/Vcompressed/Vsize/vnameSize/vextraSize",
                substr($local, 4),
            );
            $localName = $this->readAt( (int) $meta["local"] + 30, $localMeta["nameSize"] );

            if (
                $localName !== $name ||
                $localMeta["method"] !== $meta["method"] ||
                $localMeta["flags"] !== $meta["flags"]
            )
            {
                $this->issues[] = $this->headerConflict =
                    "ZIP local header and central directory disagree: " . $name;

                return false;
            }

            if (
                ($meta["flags"] & 8) === 0 &&
                ($localMeta["size"] === 0xffffffff || $localMeta["compressed"] === 0xffffffff) &&
                !$this->localZip64Sizes($localMeta, (int) $meta["local"] + 30 + $localMeta["nameSize"])
            )
            {
                $this->issues[] = $this->headerConflict =
                    "ZIP local header and central directory disagree: invalid ZIP64 size field for " . $name;

                return false;
            }

            // When bit 3 is unset, the local header must repeat the CRC and sizes
            // exactly. A contradictory header is a malformed ZIP, even when the
            // central-directory CRC happens to verify.

            if (
                ($meta["flags"] & 0x0008) === 0 &&
                ($localMeta["crc"] !== $meta["crc"] ||
                    $localMeta["compressed"] !== $meta["compressed"] ||
                    $localMeta["size"] !== $meta["size"])
            )
            {
                $this->issues[] = $this->headerConflict =
                    "ZIP local header CRC/size does not match its central-directory entry: " . $name;

                return false;
            }

            $dataStart = (int) $meta["local"] + 30 + $localMeta["nameSize"] + $localMeta["extraSize"];

            if (
                $dataStart > (int) $end["directoryOffset"] ||
                $meta["compressed"] > (int) $end["directoryOffset"] - $dataStart
            )
            {
                $this->issues[] = $this->headerConflict =
                    "Compressed ZIP resource is truncated or overlaps its directory: " . $name;

                return false;
            }

            $ranges[]             = [$meta["local"], $dataStart + $meta["compressed"]];
            $meta["dataStart"]    = $dataStart;
            $this->entries[$name] = $meta;
            $this->orderedNames[] = $name;
        }

        if ($offset !== $endDirectory)
        {
            $this->issues[] = "The ZIP central directory contains unexpected bytes.";

            return false;
        }

        usort($ranges, static fn($a, $b) => $a[0] <=> $b[0]);

        for ($i = 1; $i < count($ranges); $i++)
        {
            if ($ranges[$i][0] < $ranges[$i - 1][1])
            {
                $this->issues[] = new EgfLimit(
                    "Safety policy: overlapping ZIP entries are not inspected.",
                    "policy",
                );

                return false;
            }
        }

        return true;
    }

    /** Stream each entry, checking full length and CRC; optionally retain a bounded prefix. */

    public function inspect(string $name, int $retain = 0, ?string &$retained = null): string|EgfLimit|null
    {
        $retained = null;
        $entry    = $this->entries[$name] ?? null;

        if ( $entry === null || !is_resource($this->stream) )
        {

            return "ZIP resource is missing: " . $name;
        }

        if ( $entry["method"] === 8 && !function_exists("inflate_init") )
        {

            return new EgfLimit(
                "Verification unavailable: PHP zlib is required to decompress DEFLATE entries: " . $name,
                "egf_compat",
            );
        }

        $inflate = $entry["method"] === 8 ? @inflate_init(ZLIB_ENCODING_RAW) : null;

        if ($entry["method"] === 8 && $inflate === false)
        {

            return new EgfLimit(
                "Verification unavailable: cannot initialize ZIP DEFLATE decompressor: " . $name,
                "egf_compat",
            );
        }

        $digest    = hash_init("crc32b");
        $remaining = (int) $entry["compressed"];
        $cursor    = (int) $entry["dataStart"];
        $produced  = 0;
        $buffer    = "";

        while ($remaining > 0)
        {
            // Small input chunks cap the transient memory expansion of ZIP bombs.

            $amount = min(1024, $remaining);
            $data   = $this->readAt($cursor, $amount);

            if ($data === null)
            {

                return "ZIP entry is truncated: " . $name;
            }

            $cursor += $amount;
            $remaining -= $amount;

            if ($entry["method"] === 8)
            {
                $block = @inflate_add($inflate, $data, $remaining === 0 ? ZLIB_FINISH : ZLIB_SYNC_FLUSH);

                if ($block === false)
                {

                    return "ZIP deflate data is corrupted: " . $name;
                }
            }

            else
            {
                $block = $data;
            }

            $produced += strlen($block);

            if ($produced > (int) $entry["size"] || $produced > MAX_EGF_RESOURCE_BYTES)
            {

                return "ZIP decompressed size mismatch or safety limit: " . $name;
            }

            hash_update($digest, $block);

            if ( $retain > strlen($buffer) )
            {
                $buffer .= substr( $block, 0, $retain - strlen($buffer) );
            }
        }

        if ($entry["method"] === 8 && $remaining === 0)
        {
            if (
                (int) $entry["compressed"] === 0 ||
                inflate_get_status($inflate) !== ZLIB_STREAM_END ||
                inflate_get_read_len($inflate) !== (int) $entry["compressed"]
            )
            {

                return "ZIP deflate stream is incomplete: " . $name;
            }
        }

        $crc = strtolower( hash_final($digest) );

        if ( $produced !== (int) $entry["size"] || $crc !== strtolower( sprintf("%08x", $entry["crc"]) ) )
        {

            return "ZIP entry is damaged or has a CRC/size mismatch: " . $name;
        }

        $retained = $buffer;

        return null;
    }

    public function read(string $name, int $maxBytes, array &$issues): ?string
    {
        if ( !isset($this->entries[$name]) )
        {
            $issues[] = "Required ZIP resource is missing: " . $name;

            return null;
        }

        if ($this->entries[$name]["size"] > $maxBytes)
        {
            $issues[] = new EgfLimit(
                "Safety policy: ZIP resource exceeds inspection limit: " . $name,
                "policy",
            );

            return null;
        }

        $value   = null;
        $problem = $this->inspect($name, $maxBytes, $value);

        if ($problem !== null)
        {
            $issues[] = $problem;

            return null;
        }

        return $value;
    }
}

/** XML 1.0 Char production, applied to the entire document, including comments. */

function egfCompatXmlCharAllowed(int $cp): bool
{

    return $cp === 9 ||
        $cp === 10 ||
        $cp === 13 ||
        ($cp >= 0x20 && $cp <= 0xd7ff) ||
        ($cp >= 0xe000 && $cp <= 0xfffd) ||
        ($cp >= 0x10000 && $cp <= 0x10ffff);
}

function egfCompatCodePointUtf8(int $cp): string
{
    if ($cp < 0x80)
    {

        return chr($cp);
    }

    if ($cp < 0x800)
    {

        return chr( 0xc0 | ($cp >> 6) ) . chr( 0x80 | ($cp & 63) );
    }

    if ($cp < 0x10000)
    {

        return chr( 0xe0 | ($cp >> 12) ) . chr( 0x80 | ( ($cp >> 6) & 63 ) ) . chr( 0x80 | ($cp & 63) );
    }

    return chr( 0xf0 | ($cp >> 18) ) .
        chr( 0x80 | ( ($cp >> 12) & 63 ) ) .
        chr( 0x80 | ( ($cp >> 6) & 63 ) ) .
        chr( 0x80 | ($cp & 63) );
}

/** Decode the five predefined XML entities and valid XML numeric references only. */

function egfCompatDecodeEntities(string $raw, string &$failure): ?string
{
    $named  = [
        "amp"  => "&",
        "lt"   => "<",
        "gt"   => ">",
        "quot" => "\"",
        "apos" => "'"
    ];
    $result = "";
    $cursor = 0;

    while ( ( $amp = strpos($raw, "&", $cursor) ) !== false )
    {
        $result .= substr($raw, $cursor, $amp - $cursor);
        $end = strpos($raw, ";", $amp + 1);

        if ($end === false)
        {
            $failure = "Malformed XML entity or character reference.";

            return null;
        }

        $entity = substr($raw, $amp + 1, $end - $amp - 1);

        if ( isset($named[$entity]) )
        {
            $result .= $named[$entity];
        }

        elseif (preg_match("/^#(?:x[0-9A-Fa-f]+|[0-9]+)$/D", $entity) === 1)
        {
            $hex    = str_starts_with($entity, "#x");
            $digits = ltrim(substr($entity, $hex ? 2 : 1), "0");
            $digits = $digits === "" ? "0" : $digits;

            if ( strlen($digits) > ($hex ? 6 : 7) )
            {
                $failure = "XML numeric character reference is out of range.";

                return null;
            }

            $cp = $hex ? hexdec($digits) : (int) $digits;

            if ( !egfCompatXmlCharAllowed( (int) $cp ) )
            {
                $failure = "XML character reference denotes a forbidden XML character.";

                return null;
            }

            $result .= egfCompatCodePointUtf8( (int) $cp );
        }

        else
        {
            // In this parser, real DTDs are detected separately and never expanded;
            // without a DTD, unknown named entities are definitively undeclared.

            $failure = "Unknown or malformed XML entity reference.";

            return null;
        }

        $cursor = $end + 1;
    }

    return $result . substr($raw, $cursor);
}

// XML 1.0, fifth edition, productions 4 and 4a. Colons delimit NCNames.

const EGF_XML_START  =
    "A-Z_a-z\\x{C0}-\\x{D6}\\x{D8}-\\x{F6}\\x{F8}-\\x{2FF}\\x{370}-\\x{37D}\\x{37F}-\\x{1FFF}" .
    "\\x{200C}-\\x{200D}\\x{2070}-\\x{218F}\\x{2C00}-\\x{2FEF}\\x{3001}-\\x{D7FF}\\x{F900}-\\x{FDCF}" .
    "\\x{FDF0}-\\x{FFFD}\\x{10000}-\\x{EFFFF}";
const EGF_XML_NCNAME =
    "[" . EGF_XML_START . "][" . EGF_XML_START . "0-9.\\x{B7}\\x{300}-\\x{36F}\\x{203F}-\\x{2040}-]*";

/**
 * Namespace-aware well-formedness subset (Namespaces in XML 1.0).
 * Verify prefix bindings and duplicate *expanded* attribute names, not just
 * duplicate literal spellings. This is not schema validation.
 */

function egfCompatCheckNamespaces(array &$tree, string &$failure): bool
{
    $xmlUri   = "http://www.w3.org/XML/1998/namespace";
    $xmlnsUri = "http://www.w3.org/2000/xmlns/";
    $walk     = static function (int $id, array $inherited) use (
        &$walk,
        &$tree,
        &$failure,
        $xmlUri,
        $xmlnsUri,
    ): bool
    {
        $node     = &$tree["nodes"][$id];
        $bindings = $inherited;

        foreach ($node["attr"] as $attr => $value)
        {
            if ( $attr !== "xmlns" && !str_starts_with($attr, "xmlns:") )
            {

                continue;
            }

            $prefix = $attr === "xmlns" ? "" : substr($attr, 6);

            if (
                ($prefix !== "" && $value === "") ||
                $prefix === "xmlns" ||
                $value === $xmlnsUri ||
                ($prefix === "xml" && $value !== $xmlUri) ||
                ($prefix !== "xml" && $value === $xmlUri)
            )
            {
                $failure = "Invalid XML namespace declaration: " . $attr . ".";

                return false;
            }

            $bindings[$prefix] = $value;
        }

        $split = static function (string $name) use (&$failure): ?array
        {
            $parts = explode(":", $name);

            if ( count($parts) > 2 || in_array("", $parts, true) )
            {
                $failure = "Invalid XML qualified name: " . $name . ".";

                return null;
            }

            return count($parts) === 1 ? ["", $name] : $parts;
        };

        $element = $split($node["name"]);

        if ($element === null)
        {

            return false;
        }

        [$prefix, $local] = $element;

        if ( $prefix === "xmlns" || ( $prefix !== "" && !isset($bindings[$prefix]) ) )
        {
            $failure = "Undeclared or reserved XML element namespace prefix: " . $prefix . ".";

            return false;
        }

        $node["namespace"] = $bindings[$prefix] ?? "";
        $expanded          = [];

        foreach ($node["attr"] as $name => $value)
        {
            if ( $name === "xmlns" || str_starts_with($name, "xmlns:") )
            {

                continue;
            }

            $attribute = $split($name);

            if ($attribute === null)
            {

                return false;
            }

            [$attrPrefix, $attrLocal] = $attribute;

            if ( $attrPrefix !== "" && !isset($bindings[$attrPrefix]) )
            {
                $failure = "Undeclared XML attribute namespace prefix: " . $attrPrefix . ".";

                return false;
            }

            $uri = $attrPrefix === "" ? "" : $bindings[$attrPrefix];
            $key = strlen($uri) . ":" . $uri . ":" . $attrLocal;

            if ( isset($expanded[$key]) )
            {
                $failure = "Duplicate XML attribute under namespace expansion: " . $name . ".";

                return false;
            }

            $expanded[$key] = true;
        }

        foreach ($node["children"] as $child)
        {
            if ( !$walk($child, $bindings) )
            {

                return false;
            }
        }

        return true;
    };

    return $walk($tree["root"], ["xml" => $xmlUri]);
}

/**
 * Dependency-free, intentionally limited XML reader. XML syntax failures are
 * definite failures; features that require a native parser remain INCOMPLETE.
 */

function egfCompatParseXml(string $xml, string &$failure, bool &$unsupported): ?array
{
    $failure     = "";
    $unsupported = false;

    if (preg_match("//u", $xml) !== 1)
    {
        $failure = "XML must be valid UTF-8.";

        return null;
    }

    if (preg_match("/[^\\x{9}\\x{A}\\x{D}\\x{20}-\\x{D7FF}\\x{E000}-\\x{FFFD}\\x{10000}-\\x{10FFFF}]/u", $xml) === 1)
    {
        $failure = "XML contains a character forbidden by XML 1.0.";

        return null;
    }

    if ( egfXmlContainsDtd($xml) )
    {
        $unsupported = true;
        $failure     = "DTD / ENTITY declarations require the full XML parser.";

        return null;
    }

    $xml            = preg_replace("/^\\xEF\\xBB\\xBF/", "", $xml) ?? $xml;
    $length         = strlen($xml);
    $cursor         = 0;
    $nodes          = [];
    $stack          = [];
    $root           = null;
    $hasDeclaration = false;
    $namePattern    = EGF_XML_NCNAME . "(?::" . EGF_XML_NCNAME . ")?";

    while ($cursor < $length)
    {
        if ($xml[$cursor] !== "<")
        {
            $next = strpos($xml, "<", $cursor);

            if ($next === false)
            {
                $next = $length;
            }

            $part = substr($xml, $cursor, $next - $cursor);

            if ( str_contains($part, "]]>") )
            {
                $failure = "XML text must not contain the CDATA terminator ]]>. ";

                return null;
            }

            if ($stack === [] && preg_match("/[^\\x20\\x09\\x0A\\x0D]/", $part) === 1)
            {
                $failure = "XML text occurs outside the document root.";

                return null;
            }

            $decoded = egfCompatDecodeEntities(str_replace(["\r\n", "\r"], "\n", $part), $failure);

            if ($decoded === null)
            {

                return null;
            }

            if ($stack !== [])
            {
                $nodes[end($stack)]["text"] .= $decoded;
            }

            $cursor = $next;

            continue;
        }

        if (substr($xml, $cursor, 4) === "<!--")
        {
            $end = strpos($xml, "-->", $cursor + 4);

            if (
                $end === false ||
                ($xml[$end - 1] === "-" && $end > $cursor + 4) ||
                str_contains(substr($xml, $cursor + 4, $end - $cursor - 4), "--")
            )
            {
                $failure = "Malformed XML comment.";

                return null;
            }

            $cursor = $end + 3;

            continue;
        }

        if (substr($xml, $cursor, 9) === "<![CDATA[")
        {
            $end = strpos($xml, "]]>", $cursor + 9);

            if ($end === false || $stack === [])
            {
                $failure = "Malformed XML CDATA section.";

                return null;
            }

            $nodes[end($stack)]["text"] .= str_replace(
                ["\r\n", "\r"],
                "\n",
                substr($xml, $cursor + 9, $end - $cursor - 9),
            );
            $cursor = $end + 3;

            continue;
        }

        if (substr($xml, $cursor, 2) === "<?")
        {
            $end = strpos($xml, "?>", $cursor + 2);

            if ($end === false)
            {
                $failure = "Unterminated XML processing instruction.";

                return null;
            }

            $instruction = substr($xml, $cursor, $end - $cursor + 2);

            if ( !preg_match("/^<\\?(" . EGF_XML_NCNAME . ")(?:[ \\r\\n\\t]|\\?>)/u", $instruction, $matches) )
            {
                $failure = "Malformed XML processing instruction.";

                return null;
            }

            if (strcasecmp($matches[1], "xml") === 0)
            {
                if ($cursor !== 0 || $hasDeclaration || $root !== null || $matches[1] !== "xml")
                {
                    $failure = "XML declaration must occur exactly once at the start.";

                    return null;
                }

                $declarationPattern =
                    "/^<\\?xml\\s+version\\s*=\\s*(['\\\"])(1\\.[01])\\1" .
                    "(?:\\s+encoding\\s*=\\s*(['\\\"])([A-Za-z][A-Za-z0-9._-]*)\\3)?" .
                    "(?:\\s+standalone\\s*=\\s*(['\\\"])(yes|no)\\5)?\\s*\\?>$/D";

                if (preg_match($declarationPattern, $instruction, $decl) !== 1)
                {
                    $failure = "Malformed XML declaration.";

                    return null;
                }

                if ($decl[2] !== "1.0")
                {
                    $unsupported = true;
                    $failure     = "XML 1.1 documents require the native XML parser.";

                    return null;
                }

                if (isset($decl[4]) && $decl[4] !== "" && strcasecmp($decl[4], "UTF-8") !== 0)
                {
                    $failure = "The XML encoding declaration must specify UTF-8.";

                    return null;
                }

                $hasDeclaration = true;
            }

            $cursor = $end + 2;

            continue;
        }

        if (substr($xml, $cursor, 2) === "</")
        {
            $end     = strpos($xml, ">", $cursor + 2);
            $closing = $end === false ? "" : rtrim( substr($xml, $cursor + 2, $end - $cursor - 2) );

            if (
                $end === false ||
                $stack === [] ||
                preg_match("/^" . $namePattern . "$/Du", $closing) !== 1 ||
                $closing !== $nodes[end($stack)]["name"]
            )
            {
                $failure = "XML closing tag does not match the opening tag.";

                return null;
            }

            array_pop($stack);
            $cursor = $end + 1;

            continue;
        }

        if (substr($xml, $cursor, 2) === "<!")
        {
            // DOCTYPE is classified earlier; unknown <! ... > markup outside a
            // DTD is not legal XML and should not be reported as a technical gap.

            $failure = "Unexpected XML markup declaration.";

            return null;
        }

        $p     = $cursor + 1;
        $quote = "";

        while ($p < $length)
        {
            $char = $xml[$p];

            if ($quote !== "")
            {
                if ($char === $quote)
                {
                    $quote = "";
                }
            }

            elseif ($char === "\"" || $char === "'")
            {
                $quote = $char;
            }

            elseif ($char === ">")
            {

                break;
            }

            $p++;
        }

        if ($p === $length)
        {
            $failure = "Unterminated XML opening tag.";

            return null;
        }

        $inner       = substr($xml, $cursor + 1, $p - $cursor - 1);
        $selfClosing = str_ends_with($inner, "/");

        if ($selfClosing)
        {
            $inner = substr($inner, 0, -1);
        }

        if ( !preg_match("/^(" . $namePattern . ")(?=[ \\x09\\x0A\\x0D]|$)/Du", $inner, $m) )
        {
            $unsupported = preg_last_error() !== PREG_NO_ERROR;
            $failure     = "XML element name or opening-tag syntax is invalid or unsupported.";

            return null;
        }

        $name            = $m[1];
        $attributes      = [];
        $attributeCursor = strlen($name);
        $attrPattern     = "/\\G[ \\r\\n\\t]+(" . $namePattern . ")[ \\r\\n\\t]*=[ \\r\\n\\t]*(['\\\"])(.*?)\\2/su";

        while ( $attributeCursor < strlen($inner) )
        {
            if (trim( substr($inner, $attributeCursor) ) === "")
            {

                break;
            }

            if ( !preg_match($attrPattern, $inner, $a, 0, $attributeCursor) )
            {
                $unsupported = preg_last_error() !== PREG_NO_ERROR;
                $failure     = "Invalid XML attribute syntax or unsupported Unicode attribute name.";

                return null;
            }

            if ( array_key_exists($a[1], $attributes) || str_contains($a[3], "<") )
            {
                $failure = "XML contains a duplicate attribute or illegal angle bracket.";

                return null;
            }

            // Literal XML attribute whitespace is normalized before reference expansion.

            $value = egfCompatDecodeEntities(str_replace(["\r\n", "\r", "\n", "\t"], " ", $a[3]), $failure);

            if ($value === null)
            {

                return null;
            }

            $attributes[$a[1]] = $value;
            $attributeCursor += strlen($a[0]);
        }

        if ($stack === [] && $root !== null)
        {
            $failure = "XML document contains multiple root elements.";

            return null;
        }

        if (count($nodes) >= 50000 || count($stack) >= 64)
        {
            $unsupported = true;
            $failure     = "Safety policy: XML node count or nesting depth exceeded.";

            return null;
        }

        $id      = count($nodes);
        $nodes[] = [
            "name"     => $name,
            "attr"     => $attributes,
            "children" => [],
            "text"     => ""
        ];

        if ($stack !== [])
        {
            $nodes[end($stack)]["children"][] = $id;
        }

        else
        {
            $root = $id;
        }

        if (!$selfClosing)
        {
            $stack[] = $id;
        }

        $cursor = $p + 1;
    }

    if ($root === null || $stack !== [])
    {
        $failure = "XML document has a missing root or unclosed elements.";

        return null;
    }

    $tree = [
        "root"  => $root,
        "nodes" => $nodes
    ];

    if ( !egfCompatCheckNamespaces($tree, $failure) )
    {

        return null;
    }

    return $tree;
}

function egfCompatLocalName(string $name): string
{
    $last = strrpos($name, ":");

    return $last === false ? $name : substr($name, $last + 1);
}

function egfCompatChildren(array $tree, int $node, string $name): array
{
    $result = [];

    foreach ($tree["nodes"][$node]["children"] as $child)
    {
        if ($tree["nodes"][$child]["name"] === $name && $tree["nodes"][$child]["namespace"] === "")
        {
            $result[] = $child;
        }
    }

    return $result;
}

function egfCompatAttr(array $tree, int $node, string $key): string
{

    return (string) ($tree["nodes"][$node]["attr"][$key] ?? "");
}

/** Keep the declared type separate from the filename and sampled bytes. */

function egfCompatCollectLinks(array $tree, string $owner, array &$links): void
{
    foreach ($tree["nodes"] as $node)
    {
        $attrs = $node["attr"];

        if ( !isset($attrs["href"]) )
        {

            continue;
        }

        $path = resolveZipRelativePath($owner, $attrs["href"]);

        if ($path !== null)
        {
            $type                = strtolower( trim(explode(";", $attrs["media-type"] ?? "", 2)[0]) );
            $links[$path][$type] = true;
        }
    }
}

/** Inspect stylesheet references as XML. Do not execute transforms or load external documents. */

function egfCompatCheckStylesheets(
    EgfCompatZipReader $reader,
    array $stylesheets,
    array $links,
    bool $utf8,
    array &$issues,
): void
{
    foreach ($links as $path => $types)
    {
        if ( isset($types["text/xsl"]) || isset($types["application/xslt+xml"]) )
        {
            $stylesheets[$path] = true;
        }
    }

    $failures = [];

    foreach ($stylesheets as $name => $unused)
    {
        if (count($issues) >= MAX_EGF_CHECK_ERRORS)
        {

            break;
        }

        $name  = (string) $name;
        $types = $links[$name] ?? [];

        if ( $types && !isset($types[""]) && !array_filter(array_keys($types), "egfIsXmlMime") )
        {

            continue;
        }

        $local       = [];
        $problem     = null;
        $parseIssue  = "";
        $unsupported = false;
        $data        = $reader->read($name, MAX_EGF_SCENE_XML_BYTES, $local);
        $prepared    = $data === null ? null : egfPrepareXml($data, $utf8, $problem);
        $tree        = $prepared === null ? null : egfCompatParseXml($prepared, $parseIssue, $unsupported);
        unset($data, $prepared);

        if ($tree === null)
        {
            $reason          = $local[0] ?? $problem ?? $parseIssue;
            $failures[$name] = $unsupported ? new EgfLimit($parseIssue, "xml_feature") : $reason;

            continue;
        }

        egfCompatCollectLinks($tree, $name, $links);

        foreach ($tree["nodes"] as $node)
        {
            $href = $node["attr"]["href"] ?? null;

            if ($href === null)
            {

                continue;
            }

            $path = resolveZipRelativePath($name, $href);

            if ( $path === null || !isset($reader->entries[$path]) )
            {
                egfIssue($issues, $name . ": invalid or missing stylesheet reference: " . $href);
            }
        }

        unset($tree);
    }

    // A stylesheet linked from a later entry is mandatory regardless of ZIP order.

    foreach ($failures as $name => $problem)
    {
        if ( isset($links[$name]) )
        {
            egfIssue( $issues, egfContext($problem, (string) $name) );
        }
    }
}

/** Check an explicitly known text resource without a native XML/ZIP extension. */

function egfCompatCheckUtf8Text(EgfCompatZipReader $reader, string $path, array &$issues): void
{
    if ( !isset($reader->entries[$path]) )
    {

        return;
    }

    $body = $reader->read($path, MAX_EGF_TEXT_BYTES, $issues);

    if ($body !== null && preg_match("//u", $body) !== 1)
    {
        $issues[] = "Text resource is not valid UTF-8: " . $path;
    }
}

/**
 * A limited scope is not a technical failure. Keep its unverified checks in
 * dedicated metadata rather than injecting a fake "Verification unavailable"
 * warning in the list of operational errors.
 */

function egfCompatBuildReport(array $issues, array $details = []): array
{
    $unverifiedChecks = [
        "Full XML schema/EGF document-structure validation (basic namespace checks completed)",
        "All advanced scene and cross-resource requirements of EGF 1.0 / 1.1",
        "Deep content decoding of media resources",
    ];

    return egfReport(
        $issues,
        array_merge($details, [
            "mode"              => "limited",
            "unverified_checks" => $unverifiedChecks,
        ]),
    );
}

/** Fall back for hosting without PHP zip or SimpleXML; always an explicitly limited report. */

function egfValidateCompat(string $path): array
{
    $issues = [];
    $stats  = [
        "mode"        => "limited",
        "zip_entries" => 0
    ];

    if ( !is_file($path) || !is_readable($path) )
    {

        return egfCompatBuildReport(
            [new EgfLimit("Verification unavailable: uploaded file cannot be read.", "prerequisite")],
            ["mode" => "limited"],
        );
    }

    $reader = new EgfCompatZipReader();

    try
    {
        if ( !$reader->open($path) )
        {

            return egfCompatBuildReport(array_merge($issues, $reader->issues), ["mode" => "limited"]);
        }

        $stats["zip_entries"] = count($reader->entries);

        if ($stats["zip_entries"] < 3)
        {
            $issues[] = t("egf_package_incomplete");
        }

        $physical = egfFirstLocalHeaderIssue($path);

        if ($physical !== null)
        {
            $issues[] = $physical;
        }

        $stylesheets = [];
        $binaryTypes = [];

        foreach ($reader->orderedNames as $entry)
        {
            if ( str_ends_with($entry, "/") )
            {

                continue;
            }

            $sample = null;
            $result = $reader->inspect($entry, 4096, $sample);

            if (
                $result === null &&
                $sample !== null &&
                $reader->entries[$entry]["size"] > 4096 &&
                egfProbeXsltRoot($sample) === null
            )
            {
                $result = $reader->inspect($entry, MAX_EGF_SCENE_XML_BYTES, $sample);
            }

            if ($result !== null)
            {
                $issues[] = $result;
            }

            elseif ($sample !== null)
            {
                $type = egfBinaryTextConflict($sample);

                if ($type !== null)
                {
                    $binaryTypes[$entry] = $type;
                }

                elseif (
                    in_array(strtolower( pathinfo($entry, PATHINFO_EXTENSION) ), ["xsl", "xslt"], true) ||
                    ( egfProbeXsltRoot($sample) ?? ($reader->entries[$entry]["size"] > MAX_EGF_SCENE_XML_BYTES) )
                )
                {
                    $stylesheets[$entry] = true;
                }
            }

            if (count($issues) >= MAX_EGF_CHECK_ERRORS)
            {

                break;
            }
        }

        if (count($issues) >= MAX_EGF_CHECK_ERRORS)
        {

            return egfCompatBuildReport($issues, [
                "mode"  => "limited",
                "stats" => $stats
            ]);
        }

        $textChecked = $binaryPaths = [];

        if ( !isset($reader->entries["mimetype"]) )
        {
            $issues[] = t("mimetype_missing");
        }

        else
        {
            if ($reader->entries["mimetype"]["method"] !== 0)
            {
                $issues[] = t("mimetype_must_not_be_compressed");
            }

            if ( $reader->entries["mimetype"]["size"] !== strlen("application/egf+zip") )
            {
                $issues[] = t("mimetype_invalid_size");
            }

            $value = $reader->read("mimetype", 128, $issues);

            if ($value !== null && $value !== "application/egf+zip")
            {
                $issues[] = t("mimetype_invalid_content");
            }
        }

        $containerText = $reader->read("META-INF/container.xml", MAX_CONTAINER_XML_BYTES, $issues);

        if ($containerText === null)
        {

            return egfCompatBuildReport($issues, [
                "mode"  => "limited",
                "stats" => $stats
            ]);
        }

        $parseIssue  = "";
        $unsupported = false;
        $problem     = null;
        $prepared    = egfPrepareXml($containerText, false, $problem);

        if ($prepared === null)
        {
            $issues[] = egfContext($problem, "META-INF/container.xml");

            return egfCompatBuildReport($issues, ["stats" => $stats]);
        }

        $container = egfCompatParseXml($prepared, $parseIssue, $unsupported);

        if ($container === null)
        {
            $detail   = "Container XML: " . $parseIssue;
            $issues[] = $unsupported ? new EgfLimit($detail, "xml_feature") : $detail;

            return egfCompatBuildReport($issues, [
                "mode"  => "limited",
                "stats" => $stats
            ]);
        }

        if (
            $container["nodes"][$container["root"]]["name"] !== "container" ||
            $container["nodes"][$container["root"]]["namespace"] !== ""
        )
        {
            $issues[] = t("container_not_valid");

            return egfCompatBuildReport($issues, [
                "mode"  => "limited",
                "stats" => $stats
            ]);
        }

        if (egfCompatAttr($container, $container["root"], "version") !== "1.0")
        {
            $issues[] = t("container_version_required");
        }

        $rootfiles = egfCompatChildren($container, $container["root"], "rootfiles");

        if (count($rootfiles) !== 1)
        {
            $issues[] = t("container_one_rootfiles");
        }

        $rootfile = count($rootfiles) === 1 ? egfCompatChildren($container, $rootfiles[0], "rootfile") : [];

        if (count($rootfile) !== 1)
        {
            $issues[] = t("container_one_rootfile");

            return egfCompatBuildReport($issues, [
                "mode"  => "limited",
                "stats" => $stats
            ]);
        }

        $corePath = normalizeZipInternalPath( egfCompatAttr($container, $rootfile[0], "full-path") );

        if ($corePath === null)
        {
            $issues[] = t("rootfile_path_invalid");

            return egfCompatBuildReport($issues, [
                "mode"  => "limited",
                "stats" => $stats
            ]);
        }

        if (trim( egfCompatAttr($container, $rootfile[0], "id") ) === "")
        {
            $issues[] = t("rootfile_id_required");
        }

        $coreText = $reader->read($corePath, MAX_CORE_XML_BYTES, $issues);

        if ($coreText === null)
        {

            return egfCompatBuildReport($issues, [
                "mode"  => "limited",
                "stats" => $stats
            ]);
        }

        $problem  = null;
        $prepared = egfPrepareXml($coreText, false, $problem);

        if ($prepared === null)
        {
            $issues[] = egfContext($problem, $corePath);

            return egfCompatBuildReport($issues, ["stats" => $stats]);
        }

        $core = egfCompatParseXml($prepared, $parseIssue, $unsupported);

        if ($core === null)
        {
            $detail   = "EGF core XML: " . $parseIssue;
            $issues[] = $unsupported ? new EgfLimit($detail, "xml_feature") : $detail;

            return egfCompatBuildReport($issues, [
                "mode"  => "limited",
                "stats" => $stats
            ]);
        }

        if (
            $core["nodes"][$core["root"]]["name"] !== "egf" ||
            $core["nodes"][$core["root"]]["namespace"] !== ""
        )
        {
            $issues[] = t("core_must_have_egf_root");

            return egfCompatBuildReport($issues, [
                "mode"  => "limited",
                "stats" => $stats
            ]);
        }

        $version = egfCompatAttr($core, $core["root"], "version");

        if ($version === "")
        {
            $issues[] = t("core_version_required");

            return egfCompatBuildReport($issues, [
                "version" => $version,
                "stats"   => $stats
            ]);
        }

        elseif ( !preg_match("/^\\d+\\.\\d+$/D", $version) )
        {
            $issues[] = t("egf_version_format");

            return egfCompatBuildReport($issues, [
                "version" => $version,
                "stats"   => $stats
            ]);
        }

        elseif ( !isSupportedEgfVersion($version) )
        {
            $issues[] = new EgfLimit(
                "Verification unavailable: EGF version " .
                    $version .
                    " is outside the implemented EGF 1.0/1.1 conformance profiles.",
                "egf_compat",
            );

            return egfCompatBuildReport($issues, [
                "version" => $version,
                "stats"   => $stats
            ]);
        }

        if ($version === "1.1")
        {
            if (egfXmlEncoding($containerText) !== "UTF-8" || egfXmlEncoding($coreText) !== "UTF-8")
            {
                $issues[] = "EGF 1.1 §4 requires UTF-8 in the container and core XML.";
            }
        }

        $links = [];
        egfCompatCollectLinks($container, "META-INF/container.xml", $links);
        egfCompatCollectLinks($core, $corePath, $links);
        $metadataNodes = egfCompatChildren($core, $core["root"], "metadata");

        if (count($metadataNodes) !== 1)
        {
            $issues[] = "Expected exactly one <metadata>, found " . count($metadataNodes) . ".";
        }

        else
        {
            $metaNode           = $metadataNodes[0];
            $title              = $language = $modified = null;
            $metadataAttributes = $core["nodes"][$metaNode]["attr"];
            $dcNamespace        = "http://purl.org/dc/elements/1.1/";
            $dctermsNamespace   = "http://purl.org/dc/terms/";

            if (
                ($metadataAttributes["xmlns:dc"] ?? null) !== $dcNamespace ||
                ($metadataAttributes["xmlns:dcterms"] ?? null) !== $dctermsNamespace
            )
            {
                $issues[] = "Metadata must explicitly declare the correct dc and dcterms namespaces.";
            }

            foreach ($core["nodes"][$metaNode]["children"] as $child)
            {
                $node = $core["nodes"][$child];

                if (egfCompatLocalName($node["name"]) === "title" && $node["namespace"] === $dcNamespace)
                {
                    $title ??= normalizeMetadataValue($node["text"]);
                }

                if (egfCompatLocalName($node["name"]) === "language" && $node["namespace"] === $dcNamespace)
                {
                    $language ??= normalizeMetadataValue($node["text"]);
                }

                if (
                    $node["name"] === "meta" &&
                    $node["namespace"] === "" &&
                    ($node["attr"]["property"] ?? "") === "dcterms:modified"
                )
                {
                    $modified ??= normalizeMetadataValue($node["text"]);
                }
            }

            if ( ($title ?? "") === "" )
            {
                $issues[] = t("metadata_title_required");
            }

            if ( ($language ?? "") === "" )
            {
                $issues[] = t("metadata_language_required");
            }

            if ( ($modified ?? "") === "" )
            {
                $issues[] = t("metadata_modified_required");
            }

            elseif ( !isValidUtcDateTime($modified) )
            {
                $issues[] = t("metadata_modified_utc");
            }
        }

        $manifestNodes = egfCompatChildren($core, $core["root"], "manifest");
        $sequenceNodes = egfCompatChildren($core, $core["root"], "sequence");
        $settingNodes  = egfCompatChildren($core, $core["root"], "settings");

        if (count($manifestNodes) !== 1)
        {
            $issues[] = "Expected exactly one <manifest>, found " . count($manifestNodes) . ".";
        }

        if (count($sequenceNodes) !== 1)
        {
            $issues[] = "Expected exactly one <sequence>, found " . count($sequenceNodes) . ".";
        }

        if (count($settingNodes) !== 1)
        {
            $issues[] = "Expected exactly one <settings>, found " . count($settingNodes) . ".";
        }

        $ids       = [];
        $rolesById = [];
        $roles     = [];
        $roleToIds = [];

        if (count($manifestNodes) === 1)
        {
            foreach ($core["nodes"][$manifestNodes[0]]["children"] as $item)
            {
                if ($core["nodes"][$item]["name"] !== "item" || $core["nodes"][$item]["namespace"] !== "")
                {
                    $issues[] = t("manifest_children_item_only");

                    continue;
                }

                $id   = egfCompatAttr($core, $item, "id");
                $role = egfCompatAttr($core, $item, "role");

                if (trim($id) === "")
                {
                    $issues[] = t("manifest_item_id_required");

                    continue;
                }

                if (trim($role) === "")
                {
                    $issues[] = t("manifest_item_role_required");
                }

                if ( isset($ids[$id]) )
                {
                    $issues[] = t("manifest_duplicate_id", ["id" => $id]);
                }

                $ids[$id]           = true;
                $rolesById[$id]     = $role;
                $roles[$role]       = ($roles[$role] ?? 0) + 1;
                $roleToIds[$role][] = $id;

                if ( str_starts_with($role, "x-") )
                {
                    $issues[] = t("manifest_custom_x_roles_not_allowed");
                }

                $attrs = $core["nodes"][$item]["attr"];

                if ( !in_array($role, egfManifestRoles($version), true) )
                {
                    $issues[] = "Unknown manifest role for EGF " . $version . ": " . $role;
                }

                elseif ( $role !== "max_wrong_answers" && !array_key_exists("href", $attrs) )
                {
                    $issues[] = "Manifest item " . $id . " requires href.";
                }

                if (
                    $version === "1.1" &&
                    in_array($role, ["audio_simple", "video_simple"], true) &&
                    isset($attrs["enable-next-button-at-start"]) &&
                    !in_array($attrs["enable-next-button-at-start"], ["true", "false"], true)
                )
                {
                    $issues[] = "Invalid enable-next-button-at-start on " . $id;
                }

                $allowedTypes = egfRoleMimeTypes($role);

                if (
                    array_key_exists("href", $attrs) &&
                    $allowedTypes !== null &&
                    !in_array( (string) ($attrs["media-type"] ?? ""), $allowedTypes, true )
                )
                {
                    $issues[] = "Manifest item " . $id . ": incorrect media-type for role " . $role . ".";
                }

                if (
                    array_key_exists("href", $attrs) &&
                    $allowedTypes !== null &&
                    count($allowedTypes) > 0 &&
                    ($attrs["media-type"] ?? "") !== "" &&
                    isset($reader->entries[resolveZipRelativePath($corePath, $attrs["href"]) ?? ""])
                )
                {
                    $resource = resolveZipRelativePath($corePath, $attrs["href"]);
                    $kind     = (string) $attrs["media-type"];

                    if (
                        in_array(
                            $kind,
                            [
                                "image/png",
                                "image/jpeg",
                                "audio/wav",
                                "audio/ogg",
                                "audio/mpeg",
                                "video/mp4",
                                "video/webm",
                            ],
                            true,
                        )
                    )
                    {
                        $binaryPaths[$resource] = true;
                        $prefix                 = null;
                        $problem                = $reader->inspect($resource, 4096, $prefix);

                        if ($problem !== null)
                        {
                            $issues[] = $problem;
                        }

                        elseif ( $prefix !== null && !egfMediaHeaderLooksValid($kind, $prefix) )
                        {
                            $issues[] = "MIME signature mismatch (" . $kind . "): " . $resource;
                        }
                    }
                }

                if ( array_key_exists("href", $attrs) )
                {
                    $href = $attrs["href"];

                    if ($href === "")
                    {
                        $issues[] = t("manifest_item_empty_href", ["id" => $id]);
                    }

                    else
                    {
                        $resolved = resolveZipRelativePath($corePath, $href);

                        if ($resolved === null)
                        {
                            $issues[] = t("manifest_item_invalid_href", ["id" => $id]);
                        }

                        elseif ( !isset($reader->entries[$resolved]) )
                        {
                            $issues[] = t("manifest_item_missing_resource", [
                                "id"   => $id,
                                "path" => $resolved,
                            ]);
                        }

                        elseif (
                            $version === "1.1" &&
                            ($attrs["media-type"] ?? "") === "text/plain" &&
                            !isset($textChecked[$resolved])
                        )
                        {
                            egfCompatCheckUtf8Text($reader, $resolved, $issues);
                            $textChecked[$resolved] = true;
                        }
                    }

                    if (egfCompatAttr($core, $item, "media-type") === "")
                    {
                        $issues[] = t("manifest_item_media_type_required", ["id" => $id]);
                    }
                }

                if (
                    $role === "egf_cover" &&
                    !in_array(egfCompatAttr($core, $item, "media-type"), ["image/png", "image/jpeg"], true)
                )
                {
                    $issues[] = t("cover_must_be_png_or_jpeg");
                }

                if (
                    $role === "max_wrong_answers" &&
                    !egfIsPositiveIntegerLiteral( egfCompatAttr($core, $item, "value") )
                )
                {
                    $issues[] = t("max_wrong_answers_positive_integer");
                }
            }
        }

        foreach (
            [
                "game_title_simple",
                "congratulations_simple",
                "game_over_simple",
                "credits_simple",
                "max_wrong_answers",
            ]
            as $role
        )
        {
            if ( ($roles[$role] ?? 0) !== 1 )
            {
                $issues[] = t("manifest_role_exactly_once", ["role" => $role]);
            }
        }

        $refs = $seenRefs = [];

        if (count($sequenceNodes) === 1)
        {
            foreach ($core["nodes"][$sequenceNodes[0]]["children"] as $scene)
            {
                if (
                    $core["nodes"][$scene]["name"] !== "scene" ||
                    $core["nodes"][$scene]["namespace"] !== ""
                )
                {
                    $issues[] = t("sequence_children_scene_only");

                    continue;
                }

                $ref = egfCompatAttr($core, $scene, "ref");

                if (trim($ref) === "")
                {
                    $issues[] = t("scene_ref_required");

                    continue;
                }

                if ( !isset($ids[$ref]) )
                {
                    $issues[] = t("sequence_unknown_manifest_item", ["ref" => $ref]);
                }

                elseif (
                    function_exists("egfSceneRoles") &&
                    !in_array($rolesById[$ref], egfSceneRoles($version), true)
                )
                {
                    $issues[] = "Sequence ref \"" . $ref . "\" does not reference a Scene role.";
                }

                if ( $version === "1.1" && isset($seenRefs[$ref]) )
                {
                    $issues[] = t("sequence_duplicate_ref", ["ref" => $ref]);
                }

                $seenRefs[$ref] = true;
                $refs[]         = $ref;
            }

            if (count($refs) < 4)
            {
                $issues[] = t("sequence_minimum_scenes");
            }

            else
            {
                $expectedPositions = [
                    0                => "game_title_simple",
                    count($refs) - 3 => "congratulations_simple",
                    count($refs) - 2 => "game_over_simple",
                    count($refs) - 1 => "credits_simple",
                ];
                $messages          = [
                    "game_title_simple"      => "title_scene_first",
                    "congratulations_simple" => "congratulations_scene_antepenultimate",
                    "game_over_simple"       => "game_over_scene_penultimate",
                    "credits_simple"         => "credits_scene_last",
                ];

                foreach ($expectedPositions as $position => $role)
                {
                    if (isset($roleToIds[$role][0]) && $refs[$position] !== $roleToIds[$role][0])
                    {
                        $issues[] = t($messages[$role]);
                    }
                }
            }
        }

        if ($version === "1.1" && count($manifestNodes) === 1)
        {
            $positions = array_flip($refs);

            foreach (egfCompatChildren($core, $manifestNodes[0], "item") as $item)
            {
                $attrs = $core["nodes"][$item]["attr"];
                $role  = $attrs["role"] ?? "";

                if ($role === "background_audio")
                {
                    $from = $attrs["scope-from"] ?? "";
                    $to   = $attrs["scope-to"] ?? "";

                    if (!isset($positions[$from], $positions[$to]) || $positions[$from] > $positions[$to])
                    {
                        $issues[] =
                            "EGF §9.1.3.2: scope-from and scope-to must name Scenes in sequence order.";
                    }
                }

                if ( $role === "foreground_audio" && !isset($positions[$attrs["scene-ref"] ?? ""]) )
                {
                    $issues[] = "EGF §9.1.3.4: scene-ref must name a Scene in the sequence.";
                }
            }
        }

        if (count($settingNodes) === 1)
        {
            $count = 0;

            foreach ($core["nodes"][$settingNodes[0]]["children"] as $setting)
            {
                if (
                    $core["nodes"][$setting]["name"] !== "setting" ||
                    $core["nodes"][$setting]["namespace"] !== ""
                )
                {
                    $issues[] = t("settings_children_setting_only");

                    continue;
                }

                $ref = egfCompatAttr($core, $setting, "ref");

                if (trim($ref) === "")
                {
                    $issues[] = t("setting_ref_required");

                    continue;
                }

                if ( !isset($ids[$ref]) )
                {
                    $issues[] = t("settings_unknown_manifest_item", ["ref" => $ref]);
                }

                if (
                    isset($rolesById[$ref]) &&
                    !in_array(
                        $rolesById[$ref],
                        ["max_wrong_answers", "background_audio", "foreground_audio"],
                        true,
                    )
                )
                {
                    $issues[] = "Non-setting role in settings: " . $ref;
                }

                if (
                    isset($roleToIds["max_wrong_answers"][0]) &&
                    $ref === $roleToIds["max_wrong_answers"][0]
                )
                {
                    $count++;
                }
            }

            if ($count !== 1)
            {
                $issues[] = t("settings_max_wrong_answers_once");
            }
        }

        // Existence and well-formedness checks for all declared Scene XML resources.

        if (count($manifestNodes) === 1)
        {
            foreach ($core["nodes"][$manifestNodes[0]]["children"] as $item)
            {
                $role = egfCompatAttr($core, $item, "role");

                if ( !in_array($role, egfSceneRoles($version), true) )
                {

                    continue;
                }

                if (egfRoleMimeTypes($role) !== ["application/xml"])
                {

                    continue;
                }

                $href      = egfCompatAttr($core, $item, "href");
                $scenePath = resolveZipRelativePath($corePath, $href);

                if ( $scenePath === null || !isset($reader->entries[$scenePath]) )
                {

                    continue;
                }

                $text = $reader->read($scenePath, MAX_EGF_SCENE_XML_BYTES, $issues);

                if ($text === null)
                {

                    continue;
                }

                $prepared = egfPrepareXml($text, $version === "1.1", $problem);

                if ($prepared === null)
                {
                    $issues[] = egfContext($problem, $scenePath);

                    continue;
                }

                $sceneTree = egfCompatParseXml($prepared, $parseIssue, $unsupported);

                if ($sceneTree === null)
                {
                    $detail   = $scenePath . ": " . $parseIssue;
                    $issues[] = $unsupported ? new EgfLimit($detail, "xml_feature") : $detail;

                    continue;
                }

                if (
                    $sceneTree["nodes"][$sceneTree["root"]]["name"] !== $role ||
                    $sceneTree["nodes"][$sceneTree["root"]]["namespace"] !== ""
                )
                {
                    $issues[] = $scenePath . ": XML root does not match role " . $role . ".";
                }

                egfCompatCollectLinks($sceneTree, $scenePath, $links);
                $sceneItems = egfCompatChildren($sceneTree, $sceneTree["root"], "item");

                if (
                    in_array($role, ["game_title_simple", "congratulations_simple", "game_over_simple"], true)
                )
                {
                    $stem               = substr($role, 0, -7);
                    $expectedSceneRoles = [$stem . "_image", $stem . "_audio"];
                    $actualRoles        = [];

                    foreach ($sceneItems as $sceneItem)
                    {
                        $actualRoles[] = egfCompatAttr($sceneTree, $sceneItem, "role");
                    }

                    sort($actualRoles);
                    sort($expectedSceneRoles);

                    if ($actualRoles !== $expectedSceneRoles)
                    {
                        $issues[] = $scenePath . ": missing or invalid required scene item roles.";
                    }
                }

                foreach ($sceneTree["nodes"] as $node)
                {
                    if ( $version === "1.1" && str_starts_with($node["attr"]["role"] ?? "", "x-") )
                    {
                        $issues[] = $scenePath . ": custom role is outside strict EGF 1.1.";
                    }

                    if ($node["name"] === "item" && $node["namespace"] === "")
                    {
                        $local = $node["attr"]["role"] ?? "";
                        $types = egfRoleMimeTypes($local);

                        if (
                            $types === null &&
                            !in_array(
                                $local,
                                ["label", "content", "credit_field", "answer_to_guess", "correct_answer"],
                                true,
                            )
                        )
                        {
                            $issues[] = $scenePath . ": unknown local role " . $local;
                        }

                        elseif (
                            $types !== null &&
                            !in_array($node["attr"]["media-type"] ?? "", $types, true)
                        )
                        {
                            $issues[] = $scenePath . ": incorrect media type for " . $local;
                        }
                    }

                    foreach (["href", "full-path"] as $attr)
                    {
                        if ( !isset($node["attr"][$attr]) )
                        {

                            continue;
                        }

                        $target =
                            $attr === "href"
                                ? resolveZipRelativePath($scenePath, $node["attr"][$attr])
                                : normalizeZipInternalPath($node["attr"][$attr]);

                        if ($target === null)
                        {
                            $issues[] = $scenePath . ": invalid " . $attr . " reference.";
                        }

                        elseif ( !isset($reader->entries[$target]) )
                        {
                            $issues[] = $scenePath . ": missing resource: " . $target;
                        }

                        elseif (
                            $attr === "href" &&
                            in_array(
                                $node["attr"]["media-type"] ?? "",
                                [
                                    "image/png",
                                    "image/jpeg",
                                    "audio/wav",
                                    "audio/mpeg",
                                    "audio/ogg",
                                    "video/mp4",
                                    "video/webm",
                                ],
                                true,
                            )
                        )
                        {
                            $binaryPaths[$target] = true;
                        }

                        elseif (
                            $version === "1.1" &&
                            $attr === "href" &&
                            ($node["attr"]["media-type"] ?? "") === "text/plain" &&
                            !isset($textChecked[$target])
                        )
                        {
                            egfCompatCheckUtf8Text($reader, $target, $issues);
                            $textChecked[$target] = true;
                        }
                    }
                }
            }
        }

        foreach ($binaryTypes as $resource => $type)
        {
            if ( isset($links[$resource]["text/plain"]) )
            {
                egfIssue($issues, "Expected text/plain but detected " . $type . ": " . $resource);
            }
        }

        egfCompatCheckStylesheets($reader, $stylesheets, $links, $version === "1.1", $issues);

        if ($version === "1.1")
        {
            foreach ($reader->orderedNames as $entry)
            {
                if (
                    isset($binaryPaths[$entry]) ||
                    isset($textChecked[$entry]) ||
                    str_ends_with($entry, "/")
                )
                {

                    continue;
                }

                $extension = strtolower( pathinfo($entry, PATHINFO_EXTENSION) );

                if ( in_array($extension, ["txt", "xml", "xsl", "xslt"], true) )
                {
                    egfCompatCheckUtf8Text($reader, $entry, $issues);
                    $textChecked[$entry] = true;
                }

                if (count($issues) >= MAX_EGF_CHECK_ERRORS)
                {

                    break;
                }
            }
        }

        $stats["scenes"] = count($refs);

        return egfCompatBuildReport($issues, [
            "mode"    => "limited",
            "version" => $version,
            "stats"   => $stats
        ]);
    }

    finally
    {
        $reader->close();
    }
}
