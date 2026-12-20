<?php

declare(strict_types=1);

namespace Paymos\Fusio;

use InvalidArgumentException;
use JsonException;

/**
 * Strictly linear-time O(N) RFC 8259 JSON duplicate-key and nesting-depth scanner.
 *
 * Rejects duplicate object keys at ANY nesting level — including Unicode escape collisions
 * such as `"is_test":true,"is_\u0074est":false` — before PHP's `json_decode()` can silently
 * overwrite the earlier value.
 */
final class PaymosJsonGuard
{
    /**
     * Assert that raw JSON bytes contain valid UTF-8, no raw lone JSON surrogates,
     * nesting depth <= $maxDepth, and ZERO duplicate keys in any JSON object.
     *
     * @throws InvalidArgumentException
     */
    public static function assertNoDuplicateKeys(string $raw, int $maxDepth = 32): void
    {
        if (preg_match('//u', $raw) !== 1 || PaymosRedactor::containsRawLoneJsonSurrogate($raw)) {
            throw new InvalidArgumentException('JSON payload must be valid UTF-8 without lone surrogates.');
        }

        $len = strlen($raw);
        $i = 0;

        self::skipWs($raw, $i, $len);
        if ($i >= $len) {
            throw new InvalidArgumentException('Empty JSON payload.');
        }

        /**
         * Explicit O(N) stack frames:
         * - type: 'obj' | 'arr'
         * - state: 'key_or_end' | 'key' | 'colon' | 'val' | 'val_or_end' | 'comma_or_end'
         * - keys: array<string, true>
         *
         * @var list<array{type: 'obj'|'arr', state: string, keys: array<string, true>}>
         */
        $stack = [];
        $depth = 0;
        $doneRoot = false;

        while ($i < $len) {
            self::skipWs($raw, $i, $len);
            if ($i >= $len) {
                break;
            }

            if ($doneRoot) {
                throw new InvalidArgumentException('Unexpected trailing content after JSON root value.');
            }

            $ch = $raw[$i];

            if ($depth > 0) {
                $topIdx = $depth - 1;
                $topType = $stack[$topIdx]['type'];
                $topState = $stack[$topIdx]['state'];

                if ($topType === 'obj') {
                    if ($topState === 'key_or_end' && $ch === '}') {
                        array_pop($stack);
                        $depth--;
                        $i++;
                        if ($depth === 0) {
                            $doneRoot = true;
                        } else {
                            $stack[$depth - 1]['state'] = 'comma_or_end';
                        }
                        continue;
                    }
                    if ($topState === 'key_or_end' || $topState === 'key') {
                        if ($ch !== '"') {
                            throw new InvalidArgumentException('Expected JSON object key string.');
                        }
                        $decodedKey = self::readAndDecodeString($raw, $i, $len);
                        if (isset($stack[$topIdx]['keys'][$decodedKey])) {
                            throw new InvalidArgumentException('Duplicate JSON object key detected.');
                        }
                        $stack[$topIdx]['keys'][$decodedKey] = true;
                        $stack[$topIdx]['state'] = 'colon';
                        continue;
                    }
                    if ($topState === 'colon') {
                        if ($ch !== ':') {
                            throw new InvalidArgumentException('Expected ":" after JSON object key.');
                        }
                        $stack[$topIdx]['state'] = 'val';
                        $i++;
                        continue;
                    }
                    if ($topState === 'comma_or_end') {
                        if ($ch === ',') {
                            $stack[$topIdx]['state'] = 'key';
                            $i++;
                            continue;
                        }
                        if ($ch === '}') {
                            array_pop($stack);
                            $depth--;
                            $i++;
                            if ($depth === 0) {
                                $doneRoot = true;
                            } else {
                                $stack[$depth - 1]['state'] = 'comma_or_end';
                            }
                            continue;
                        }
                        throw new InvalidArgumentException('Expected "," or "}" in JSON object.');
                    }
                } else {
                    // Array
                    if ($topState === 'val_or_end' && $ch === ']') {
                        array_pop($stack);
                        $depth--;
                        $i++;
                        if ($depth === 0) {
                            $doneRoot = true;
                        } else {
                            $stack[$depth - 1]['state'] = 'comma_or_end';
                        }
                        continue;
                    }
                    if ($topState === 'comma_or_end') {
                        if ($ch === ',') {
                            $stack[$topIdx]['state'] = 'val';
                            $i++;
                            continue;
                        }
                        if ($ch === ']') {
                            array_pop($stack);
                            $depth--;
                            $i++;
                            if ($depth === 0) {
                                $doneRoot = true;
                            } else {
                                $stack[$depth - 1]['state'] = 'comma_or_end';
                            }
                            continue;
                        }
                        throw new InvalidArgumentException('Expected "," or "]" in JSON array.');
                    }
                }
            }

            // Parse a JSON value at root or in 'val' / 'val_or_end' state
            if ($ch === '{') {
                if ($depth + 1 > $maxDepth) {
                    throw new InvalidArgumentException('JSON nesting depth exceeded maximum allowed limit.');
                }
                $stack[] = ['type' => 'obj', 'state' => 'key_or_end', 'keys' => []];
                $depth++;
                $i++;
                continue;
            }
            if ($ch === '[') {
                if ($depth + 1 > $maxDepth) {
                    throw new InvalidArgumentException('JSON nesting depth exceeded maximum allowed limit.');
                }
                $stack[] = ['type' => 'arr', 'state' => 'val_or_end', 'keys' => []];
                $depth++;
                $i++;
                continue;
            }
            if ($ch === '"') {
                self::skipString($raw, $i, $len);
            } elseif ($ch === 't' && substr($raw, $i, 4) === 'true') {
                $i += 4;
            } elseif ($ch === 'f' && substr($raw, $i, 5) === 'false') {
                $i += 5;
            } elseif ($ch === 'n' && substr($raw, $i, 4) === 'null') {
                $i += 4;
            } elseif ($ch === '-' || ($ch >= '0' && $ch <= '9')) {
                self::skipNumber($raw, $i, $len);
            } else {
                throw new InvalidArgumentException('Invalid JSON value token.');
            }

            if ($depth === 0) {
                $doneRoot = true;
            } else {
                $stack[$depth - 1]['state'] = 'comma_or_end';
            }
        }

        if (!$doneRoot || $depth !== 0) {
            throw new InvalidArgumentException('Incomplete or unterminated JSON payload.');
        }
    }

    private static function skipWs(string $raw, int &$i, int $len): void
    {
        while ($i < $len) {
            $c = $raw[$i];
            if ($c === ' ' || $c === "\t" || $c === "\n" || $c === "\r") {
                $i++;
            } else {
                break;
            }
        }
    }

    private static function skipString(string $raw, int &$i, int $len): void
    {
        $i++; // opening '"'
        while ($i < $len) {
            $c = $raw[$i];
            if ($c === '"') {
                $i++;

                return;
            }
            if ($c === '\\') {
                $i += 2;
                if ($i > $len) {
                    throw new InvalidArgumentException('Unterminated JSON string escape.');
                }
                continue;
            }
            if (ord($c) < 0x20) {
                throw new InvalidArgumentException('Unescaped control character in JSON string.');
            }
            $i++;
        }

        throw new InvalidArgumentException('Unterminated JSON string.');
    }

    private static function readAndDecodeString(string $raw, int &$i, int $len): string
    {
        $start = $i;
        self::skipString($raw, $i, $len);
        $literal = substr($raw, $start, $i - $start);
        try {
            $decoded = json_decode($literal, true, 2, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new InvalidArgumentException('Invalid JSON object key escape.', 0, $e);
        }
        if (!is_string($decoded)) {
            throw new InvalidArgumentException('Invalid JSON object key.');
        }

        return $decoded;
    }

    private static function skipNumber(string $raw, int &$i, int $len): void
    {
        if ($i < $len && $raw[$i] === '-') {
            $i++;
        }
        if ($i >= $len) {
            throw new InvalidArgumentException('Invalid JSON number.');
        }
        if ($raw[$i] === '0') {
            $i++;
        } elseif ($raw[$i] >= '1' && $raw[$i] <= '9') {
            $i++;
            while ($i < $len && $raw[$i] >= '0' && $raw[$i] <= '9') {
                $i++;
            }
        } else {
            throw new InvalidArgumentException('Invalid JSON number.');
        }

        if ($i < $len && $raw[$i] === '.') {
            $i++;
            if ($i >= $len || $raw[$i] < '0' || $raw[$i] > '9') {
                throw new InvalidArgumentException('Invalid JSON fraction.');
            }
            while ($i < $len && $raw[$i] >= '0' && $raw[$i] <= '9') {
                $i++;
            }
        }

        if ($i < $len && ($raw[$i] === 'e' || $raw[$i] === 'E')) {
            $i++;
            if ($i < $len && ($raw[$i] === '+' || $raw[$i] === '-')) {
                $i++;
            }
            if ($i >= $len || $raw[$i] < '0' || $raw[$i] > '9') {
                throw new InvalidArgumentException('Invalid JSON exponent.');
            }
            while ($i < $len && $raw[$i] >= '0' && $raw[$i] <= '9') {
                $i++;
            }
        }
    }
}
