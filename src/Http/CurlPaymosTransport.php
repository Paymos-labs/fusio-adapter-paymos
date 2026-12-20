<?php

declare(strict_types=1);

namespace Paymos\Fusio\Http;

use Paymos\Fusio\PaymosCatalog;
use Paymos\Fusio\PaymosException;
use Paymos\Fusio\PaymosRedactor;

/**
 * Hardened ext-curl HTTP transport for Paymos Merchant API v1.
 *
 * Security invariants:
 * - Pre-resolves DNS and validates EVERY IP via PaymosSsrfGuard before connecting.
 * - Pins the verified IP with `CURLOPT_RESOLVE` to eliminate DNS-rebinding TOCTOU windows.
 * - Ignores ambient proxy environment variables (`CURLOPT_PROXY => ''`, `CURLOPT_NOPROXY => '*'`).
 * - Disables all redirects (`CURLOPT_FOLLOWLOCATION => false`, `CURLOPT_MAXREDIRS => 0`).
 * - Enforces Slowloris wall-clock timeout and strict <= 1 MiB response body limit.
 * - Verifies TLS peer + host on HTTPS (`CURLOPT_SSL_VERIFYPEER => true`, `CURLOPT_SSL_VERIFYHOST => 2`).
 */
final class CurlPaymosTransport implements PaymosTransportInterface
{
    /** @var (callable(string): list<string>)|null */
    private $dnsResolver;

    /**
     * @param (callable(string): list<string>)|null $dnsResolver Optional resolver override for unit tests
     */
    public function __construct(?callable $dnsResolver = null)
    {
        $this->dnsResolver = $dnsResolver;
    }

    public function send(
        string $method,
        string $url,
        array $headers,
        string $body,
        int $timeoutSeconds,
        bool $allowLoopbackHttp = false
    ): HttpResponse {
        $parsed = parse_url($url);
        if (!is_array($parsed) || !isset($parsed['scheme'], $parsed['host'])) {
            throw new PaymosException('Transport rejected malformed request URL.');
        }

        $scheme = strtolower((string) $parsed['scheme']);
        if ($scheme !== 'https' && !($allowLoopbackHttp && $scheme === 'http')) {
            throw new PaymosException('Transport only permits HTTPS (or loopback HTTP in explicit test mode).');
        }

        $host = (string) $parsed['host'];
        $port = isset($parsed['port']) ? (int) $parsed['port'] : ($scheme === 'https' ? 443 : 80);

        $pinned = PaymosSsrfGuard::resolveAndPinHost($host, $allowLoopbackHttp, $this->dnsResolver);
        $resolveEntry = PaymosSsrfGuard::formatCurlResolveEntry($host, $port, $pinned['address']);

        $ch = curl_init($url);
        if ($ch === false) {
            throw new PaymosException('Failed to initialize curl transport handle.');
        }

        $responseHeaders = [];
        $responseBody = '';
        $bodyBytes = 0;
        $headerBytes = 0;
        $exceededCap = false;
        $deadline = microtime(true) + (float) max(1, $timeoutSeconds) + 0.5;
        $timedOut = false;

        $curlHeaders = [];
        foreach ($headers as $name => $val) {
            if (PaymosRedactor::containsControlChar($name) || PaymosRedactor::containsControlChar($val)) {
                curl_close($ch);
                throw new PaymosException('Transport rejected HTTP header containing control characters.');
            }
            $curlHeaders[] = "{$name}: {$val}";
        }
        // Disable cURL's automatic Expect: 100-continue header on POST bodies
        $curlHeaders[] = 'Expect:';

        $allowedProto = ($scheme === 'https') ? CURLPROTO_HTTPS : (CURLPROTO_HTTP | CURLPROTO_HTTPS);

        $opts = [
            CURLOPT_CUSTOMREQUEST    => strtoupper($method),
            CURLOPT_HTTPHEADER       => $curlHeaders,
            CURLOPT_RETURNTRANSFER   => false,
            CURLOPT_HEADER           => false,
            CURLOPT_FOLLOWLOCATION   => false,
            CURLOPT_MAXREDIRS        => 0,
            CURLOPT_PROXY            => '',
            CURLOPT_NOPROXY          => '*',
            CURLOPT_RESOLVE          => [$resolveEntry],
            CURLOPT_CONNECTTIMEOUT   => min($timeoutSeconds, 10),
            CURLOPT_TIMEOUT          => $timeoutSeconds,
            CURLOPT_LOW_SPEED_LIMIT  => 1,
            CURLOPT_LOW_SPEED_TIME   => max(1, $timeoutSeconds),
            CURLOPT_NOSIGNAL         => true,
            CURLOPT_PROTOCOLS        => $allowedProto,
            CURLOPT_SSL_VERIFYPEER   => true,
            CURLOPT_SSL_VERIFYHOST   => 2,
            CURLOPT_HEADERFUNCTION   => static function ($handle, string $headerLine) use (&$responseHeaders, &$headerBytes, $deadline, &$timedOut): int {
                if (microtime(true) > $deadline) {
                    $timedOut = true;

                    return 0;
                }
                $lineLen = strlen($headerLine);
                $headerBytes += $lineLen;
                if ($headerBytes > 65536) {
                    return 0;
                }
                $colon = strpos($headerLine, ':');
                if ($colon !== false) {
                    $hName = strtolower(trim(substr($headerLine, 0, $colon)));
                    $hVal = trim(substr($headerLine, $colon + 1));
                    if ($hName !== '') {
                        $responseHeaders[$hName][] = $hVal;
                    }
                }

                return $lineLen;
            },
            CURLOPT_WRITEFUNCTION    => static function ($handle, string $chunk) use (&$responseBody, &$bodyBytes, &$exceededCap, $deadline, &$timedOut): int {
                if (microtime(true) > $deadline) {
                    $timedOut = true;

                    return 0;
                }
                $chunkLen = strlen($chunk);
                if ($bodyBytes + $chunkLen > PaymosCatalog::MAX_RESPONSE_BYTES) {
                    $exceededCap = true;

                    return 0;
                }
                $responseBody .= $chunk;
                $bodyBytes += $chunkLen;

                return $chunkLen;
            },
        ];

        if ($body !== '') {
            $opts[CURLOPT_POSTFIELDS] = $body;
        }

        if ($pinned['family'] === 4) {
            $opts[CURLOPT_IPRESOLVE] = CURL_IPRESOLVE_V4;
        } elseif ($pinned['family'] === 6) {
            $opts[CURLOPT_IPRESOLVE] = CURL_IPRESOLVE_V6;
        }

        curl_setopt_array($ch, $opts);
        $ok = curl_exec($ch);
        $errno = curl_errno($ch);
        $statusCode = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);

        if ($exceededCap) {
            throw new PaymosException('Paymos API response exceeded 1 MiB maximum allowed size.');
        }
        if ($timedOut || $errno === CURLE_OPERATION_TIMEDOUT) {
            throw new PaymosException('Paymos API request timed out.');
        }
        if ($ok === false || $errno !== 0) {
            throw new PaymosException("Paymos API transport error (curl code {$errno}).");
        }

        return new HttpResponse($statusCode, $responseHeaders, $responseBody);
    }
}
