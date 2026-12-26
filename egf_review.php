<?php

declare(strict_types=1);

/** Supplementary observations cannot turn optional package features into fatal errors. */

final class EgfReview
{
    private array $messages   = [
        "warning" => [],
        "info"    => []
    ];
    private bool $truncated   = false;
    public array $audioScopes = [];
    public array $dc          = [];
    public array $extras      = [];
    public int $extraCount    = 0;
    public int $detachedCount = 0;

    public function note(string $code, string $message, string $severity = "warning"): void
    {
        if (count($this->messages[$severity]) >= MAX_EGF_CHECK_ERRORS)
        {
            $this->truncated = true;

            return;
        }

        // Restrict the amount of user-controlled text retained for display.

        if (strlen($message) > 1024)
        {
            $message =
                (preg_replace( "/[\\xC0-\\xFF][\\x80-\\xBF]{0,2}$/D", "", substr($message, 0, 1024) ) ?? "") . "…";
        }

        $this->messages[$severity][$message] = compact("severity", "code", "message");
    }

    public function finish(array $report): array
    {
        foreach ([
            "warning" => "warnings",
            "info"    => "information"
        ] as $level => $field)
        {
            $report[$field] = array_column($this->messages[$level], "message");

            foreach ($this->messages[$level] as $entry)
            {
                $report["diagnostics"][] = $entry;
            }
        }

        $report["diagnostic_limit_reached"]       = $report["diagnostic_limit_reached"] || $this->truncated;
        $report["audio_scopes"]                   = $this->audioScopes;
        $report["metadata"]["optional_dc_counts"] = $this->dc;
        $report["stats"]["unreferenced_files"]    = $this->extraCount;
        $report["stats"]["outside_core_tree"]     = $this->extraCount + $this->detachedCount;
        $report["unreferenced"]                   = $this->extras;

        return $report;
    }

    /** Inspect ordinary attributes on standard elements, leaving foreign vocabularies alone. */

    public function attributes(SimpleXMLElement $node, string $path, array $allowed): void
    {
        foreach ($node->attributes() as $key => $unused)
        {
            if ( !in_array($key, $allowed, true) )
            {
                $id    = (string) ( $node["id"] ?? ($node["role"] ?? "") );
                $label = "<" . $node->getName() . ">" . ($id === "" ? "" : " [" . $id . "]");
                $this->note(
                    "extra_attribute",
                    $path .
                        ": " .
                        $label .
                        " @" .
                        $key .
                        " is not documented here. Check spelling or local extension.",
                );
            }
        }
    }

    public function core(
        SimpleXMLElement $root,
        string $path,
        string $version,
        ?SimpleXMLElement $container,
    ): void
    {
        if ($container !== null)
        {
            $this->attributes($container, "META-INF/container.xml", ["version"]);

            foreach ($container->xpath("./rootfiles") ?: [] as $group)
            {
                $this->attributes($group, "META-INF/container.xml", []);

                foreach ($group->xpath("./rootfile") ?: [] as $file)
                {
                    $this->attributes($file, "META-INF/container.xml", ["id", "full-path"]);
                }
            }
        }

        $this->attributes($root, $path, ["version"]);

        foreach ($root->xpath("./metadata | ./manifest | ./sequence | ./settings") ?: [] as $section)
        {
            $this->attributes($section, $path, []);
        }

        foreach ($root->xpath("./sequence/scene | ./settings/setting") ?: [] as $ref)
        {
            $this->attributes($ref, $path, ["ref"]);
        }

        foreach ($root->xpath("./manifest/item") ?: [] as $item)
        {
            $role    = (string) $item["role"];
            $allowed =
                $role === "max_wrong_answers"
                    ? ["id", "role", "value"]
                    : ["id", "role", "href", "media-type"];

            if ($version === "1.1")
            {
                $allowed = array_merge(
                    $allowed,
                    match ($role)
                    {
                        "audio_simple", "video_simple" => ["enable-next-button-at-start"],
                        "background_audio"             => ["scope-from", "scope-to"],
                        "foreground_audio"             => ["scene-ref"],
                        default                        => [],
                    },
                );
            }

            $this->attributes($item, $path, $allowed);
        }

        $optional = [
            "creator",
            "subject",
            "description",
            "publisher",
            "contributor",
            "identifier",
            "date",
            "type",
            "format",
            "source",
            "relation",
            "coverage",
            "rights",
        ];

        foreach ($root->xpath("./metadata") ?: [] as $metadata)
        {
            foreach ($metadata->children("http://purl.org/dc/elements/1.1/") as $name => $field)
            {
                if ($name === "title" || $name === "language")
                {

                    continue;
                }

                if ( !in_array($name, $optional, true) )
                {
                    $this->note(
                        "unknown_dc",
                        $path . ": dc:" . $name . " is outside the Dublin Core element set.",
                    );

                    continue;
                }

                $this->dc[$name] = ($this->dc[$name] ?? 0) + 1;

                if ( trim( (string) $field ) === "" && !$field->xpath("./*") )
                {
                    $this->note(
                        "empty_dc",
                        $path . ": optional dc:" . $name . " #" . $this->dc[$name] . " is empty.",
                    );
                }
            }

            foreach ($metadata->xpath("./meta[@property=\"dcterms:modified\"]") ?: [] as $i => $meta)
            {
                $this->attributes($meta, $path, ["property"]);

                if ( $i > 0 && !isValidUtcDateTime( normalizeMetadataValue( (string) $meta ) ) )
                {
                    $this->note(
                        "additional_modified",
                        $path . ": additional dcterms:modified is not a UTC dateTime.",
                    );
                }
            }
        }

        if ($this->dc)
        {
            $this->note(
                "dc_inventory",
                "Optional Dublin Core fields: " . implode( ", ", array_keys($this->dc) ) . ".",
                "info",
            );
        }
    }

    public function scene(SimpleXMLElement $scene, string $path, string $role, string $version): void
    {
        $this->attributes($scene, $path, []);

        foreach ($scene->xpath("./item | ./item[@role=\"credit_field\"]/item") ?: [] as $item)
        {
            $local   = (string) $item["role"];
            $allowed = match ($local)
            {
                "answer_to_guess"                  => $version === "1.1"
                    ? ["value", "case-sensitive", "diacritic-sensitive"]
                    : ["value", "case-sensitive"],
                "correct_answer"                   => ["value"],
                "credit_field", "label", "content" => [],
                default                            => ["href", "media-type"],
            };

            $this->attributes( $item, $path, array_merge(["id", "role"], $allowed) );

            if (
                $version === "1.1" &&
                $role === "mcq_simple" &&
                isset($item["href"]) &&
                in_array(
                    $local,
                    [
                        "mcq_question_text",
                        "good_answer_text",
                        "wrong_answer_text1",
                        "wrong_answer_text2",
                        "wrong_answer_text3",
                    ],
                    true,
                ) &&
                trim( (string) $item, " \t\r\n" ) !== ""
            )
            {
                $this->note(
                    "inline_ignored",
                    $path .
                        " [" .
                        $local .
                        "]: href takes precedence. " .
                        "Inline text is ignored and cannot replace a missing external resource.",
                );
            }
        }
    }

    /** Use one-based occurrences. EGF 1.0 allows repeated scene IDs. */

    public function scopes(SimpleXMLElement $core, string $version, array $sequence, array $roles): void
    {
        $active = [];

        foreach ($core->xpath("./settings/setting") ?: [] as $setting)
        {
            $active[(string) $setting["ref"]] = true;
        }

        $first     = $last = null;
        $positions = [];

        foreach ($sequence as $i => $ref)
        {
            $positions[$ref] = $i;

            if ($first === null && ($roles[$ref] ?? "") !== "game_title_simple")
            {
                $first = $i;
            }

            if ($last === null && ($roles[$ref] ?? "") === "congratulations_simple")
            {
                $last = $i - 1;
            }
        }

        foreach ($core->xpath("./manifest/item[@role=\"background_audio\"]") ?: [] as $audio)
        {
            $id       = (string) $audio["id"];
            $implicit = $version === "1.0";
            $from     = $implicit ? $first : $positions[(string) $audio["scope-from"]] ?? null;
            $to       = $implicit ? $last : $positions[(string) $audio["scope-to"]] ?? null;
            $defined  = $from !== null && $to !== null && $from <= $to;

            if (count($this->audioScopes) >= MAX_EGF_CHECK_ERRORS)
            {
                $this->truncated = true;

                break;
            }

            $this->audioScopes[] = [
                "id"             => $id,
                "implicit"       => $implicit,
                "in_settings"    => isset($active[$id]),
                "from"           => $defined ? $sequence[$from] : null,
                "to"             => $defined ? $sequence[$to] : null,
                "first_position" => $defined ? $from + 1 : null,
                "last_position"  => $defined ? $to + 1 : null,
            ];

            if ( !$implicit || !isset($active[$id]) )
            {

                continue;
            }

            if (!$defined)
            {
                $this->note(
                    "empty_legacy_scope",
                    $id . ": no gameplay scene for the implicit EGF 1.0 background audio scope.",
                );
            }

            else
            {
                $this->note(
                    "implicit_scope",
                    sprintf(
                        "%s: implicit EGF 1.0 background audio scope %s (#%d) to %s (#%d).",
                        $id,
                        $sequence[$from],
                        $from + 1,
                        $sequence[$to],
                        $to + 1,
                    ),
                    "info",
                );
            }
        }
    }
}
