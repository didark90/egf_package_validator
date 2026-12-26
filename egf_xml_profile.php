<?php

declare(strict_types=1);

/**
 * Recognise a common subset of XML 1.1 and XML 1.0 Fifth Edition.
 * The XML version is independent of the EGF version. Never feed an unsupported
 * XML 1.1 document directly to libxml, which may silently read it as XML 1.0.
 */

function egfXmlProfile(string $xml, bool $native, string|EgfLimit|null &$problem): ?string
{
    if (
        preg_match(
            "~^(?:\\xEF\\xBB\\xBF)?<\\?xml[ \\t\\r\\n]+version[ \\t\\r\\n]*=[ \\t\\r\\n]*([\"'])([^\"']+)\\1~",
            $xml,
            $decl,
        ) &&
        $decl[2] !== "1.0"
    )
    {
        if ( !preg_match("/^1\\.[0-9]+$/D", $decl[2]) )
        {
            $problem = "Malformed XML version declaration.";

            return null;
        }

        if (!$native || $decl[2] !== "1.1")
        {
            $problem = new EgfLimit("Unsupported XML declaration for this parser.", "xml_version");

            return null;
        }

        $declaration = substr( $xml, 0, (int) strpos($xml, "?>") );

        if (
            preg_match("/[\\x{85}\\x{2028}]/u", $declaration) ||
            preg_match("/[\\x01-\\x08\\x0B\\x0C\\x0E-\\x1F\\x7F-\\x{84}\\x{86}-\\x{9F}]/u", $xml)
        )
        {
            $problem = "Forbidden literal character in XML 1.1.";

            return null;
        }

        // Control references below U+0020 and namespace prefix undeclarations
        // cannot be preserved by this XML 1.0 tree representation.

        if (
            preg_match(
                "~&#(?:0*(?:[1-8]|11|12|1[4-9]|2[0-9]|3[01])|x0*(?:[1-8BbCcEeFf]|1[0-9a-fA-F]));~",
                $xml,
            ) ||
            preg_match("~\\bxmlns:[^=\\s]+[ \\t\\r\\n]*=[ \\t\\r\\n]*(?:\"\"|'')~", $xml)
        )
        {
            $problem = new EgfLimit("XML 1.1 features outside the shared XML subset.", "xml11_feature");

            return null;
        }

        $xml = substr_replace($xml, "1.0", strlen($decl[0]) - 4, 3);
        $xml = str_replace(["\r\n", "\r\u{85}", "\r", "\u{85}", "\u{2028}"], "\n", $xml);
    }

    $start = null;

    if ( !egfXmlContainsDtd($xml, $start) )
    {

        return $xml;
    }

    if ( !$native || $start === null || !egfInternalSubsetAllowed($xml, $start) )
    {
        $problem = new EgfLimit(
            "External, complex or unsupported DTD/entity declarations are not evaluated.",
            "xml_dtd",
        );

        return null;
    }

    return $xml;
}

/**
 * Allow a bare DOCTYPE or a small internal subset of plain text entities
 * and simple element declarations. The parser still checks well-formedness.
 * No external IDs, parameter entities, nested replacements or markup in literals.
 */

function egfInternalSubsetAllowed(string $xml, int $start): bool
{
    $head = substr($xml, $start, 32768);

    if ( !preg_match("~^<!DOCTYPE[ \\t\\r\\n]+[A-Za-z_:][A-Za-z0-9_.:-]*[ \\t\\r\\n]*(\\[|>)~", $head, $m) )
    {

        return false;
    }

    $pos = strlen($m[0]);

    if ($m[1] === "[")
    {
        $maxLiteral = 0;
        $count      = 0;

        while (true)
        {
            $pos += strspn($head, " \t\r\n", $pos);

            if ( preg_match("~\\G\\][ \\t\\r\\n]*>~", $head, $m, 0, $pos) )
            {
                $pos += strlen($m[0]);

                break;
            }

            if (++$count > 64)
            {

                return false;
            }

            if (
                preg_match(
                    "~\\G<!ENTITY[ \\t\\r\\n]+([A-Za-z_:][A-Za-z0-9_.:-]*)[ \\t\\r\\n]+(?:\"([^\"<%&]*)\"|'([^'<%&]*)')[ \\t\\r\\n]*>~",
                    $head,
                    $m,
                    0,
                    $pos,
                )
            )
            {
                if ( in_array($m[1], ["amp", "lt", "gt", "apos", "quot"], true) )
                {

                    return false;
                }

                $maxLiteral = max( $maxLiteral, strlen($m[2] ?? ""), strlen($m[3] ?? "") );

                if ($maxLiteral > 1024)
                {

                    return false;
                }
            }

            elseif (
                !preg_match(
                    "~\\G<!ELEMENT[ \\t\\r\\n]+[A-Za-z_:][A-Za-z0-9_.:-]*[ \\t\\r\\n]+(?:EMPTY|ANY|\\(#PCDATA\\))\\s*>~",
                    $head,
                    $m,
                    0,
                    $pos,
                )
            )
            {

                return false;
            }

            $pos += strlen($m[0]);
        }

        if ( $maxLiteral && substr_count($xml, "&") > intdiv(1048576, $maxLiteral) )
        {

            return false;
        }
    }

    // Never let a second declaration escape the restricted grammar.

    return !egfXmlContainsDtd( substr($xml, $start + $pos) );
}
