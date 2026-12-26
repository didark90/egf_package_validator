<?php

declare(strict_types=1);

/** Streaming validation of PNG indexed pixels, including packed Adam7 passes. */

final class EgfIndexedRows
{
    private array $starts    = [];
    private int $width       = 0;
    private int $filter      = 0;
    private string $current  = "";
    private string $previous = "";
    public int $entries      = 0;

    public function __construct(private int $bits)
    {
    }

    public function pass(int $firstRow, int $width): void
    {
        $this->starts[$firstRow] = $width;
    }

    public function start(int $row, int $filter): void
    {
        if ( isset($this->starts[$row]) )
        {
            $this->previous = "";
            $this->width    = $this->starts[$row];
        }

        $this->filter  = $filter;
        $this->current = "";
    }

    private static function paeth(int $a, int $b, int $c): int
    {
        $pa = abs($b - $c);
        $pb = abs($a - $c);
        $pc = abs($a + $b - 2 * $c);

        return ($pa <= $pb && $pa <= $pc) ? $a : ($pb <= $pc ? $b : $c);
    }

    public function feed(string $chunk, bool $end): bool
    {
        // With a full palette, all bit patterns are valid.

        if ( $this->entries === (1 << $this->bits) )
        {

            return true;
        }

        $this->current .= $chunk;

        if (!$end)
        {

            return true;
        }

        $n         = strlen($this->current);
        $mask      = (1 << $this->bits) - 1;
        $pixels    = 0;
        $left      = 0;
        $upperLeft = 0;

        for ($i = 0; $i < $n; ++$i)
        {
            $up         = isset($this->previous[$i]) ? ord($this->previous[$i]) : 0;
            $prediction = match ($this->filter)
            {
                0 => 0,
                1 => $left,
                2 => $up,
                3 => ($left + $up) >> 1,
                4 => self::paeth($left, $up, $upperLeft),
            };

            $byte              = (ord($this->current[$i]) + $prediction) & 255;
            $this->current[$i] = chr($byte);
            $left              = $byte;
            $upperLeft         = $up;

            for ($shift = 8 - $this->bits; $shift >= 0 && $pixels < $this->width; $shift -= $this->bits)
            {
                if ( ( ($byte >> $shift) & $mask ) >= $this->entries )
                {

                    return false;
                }

                $pixels++;
            }
        }

        $this->previous = $this->current;

        return true;
    }
}
