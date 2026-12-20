<?php

namespace WebLAgence\LaravelFacebookPixel;

use Illuminate\Support\Traits\Macroable;

/**
 * Class LaravelFacebookPixel
 * @package WebLAgence\LaravelFacebookPixel
 */
class LaravelFacebookPixel
{
    use Macroable;
    
    /**
     * @var string
     */
    protected $id;

    /**
     * @var bool
     */
    protected bool $enabled = true;

    /**
     * @var string
     */
    protected $cspNonceCallback;

    /**
     * LaravelFacebookPixel constructor.
     * @param $id
     */
    public function __construct($id)
    {
        $this->id = $id;
        $this->enabled = true;
        $this->cspNonceCallback = '';
    }
    
    /**
     * Return the Facebook Pixel id.
     *
     * @return string
     */
    public function id()
    {
        return $this->id;
    }
    
    /**
     * @param $id
     * @return $this
     */
    public function setId($id)
    {
        $this->id = $id;
        
        return $this;
    }
    
    /**
     * Enable Facebook Pixel scripts rendering.
     */
    public function enable()
    {
        $this->enabled = true;
    }
    
    /**
     * Disable Facebook Pixel scripts rendering.
     */
    public function disable()
    {
        $this->enabled = false;
    }
    
    /**
     * @return bool
     */
    public function isEnabled()
    {
        return $this->enabled;
    }

    /**
     * @return string
     */
    public function getCspNonceCallback()
    {
        return $this->cspNonceCallback;
    }

    /**
     * @param string $callback
     */
    public function addCspNonce($callback)
    {
        if (!function_exists($callback)) {
            return;
        }
        $this->cspNonceCallback = $callback;
    }
    
    /**
     * @return string
     */
    public function bodyContent()
    {
        $facebookPixelSession = session()->pull('facebookPixelSession', []);
        $pixelCode = "";
        if (count($facebookPixelSession) > 0) {
            $jsonFlags = JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE;
            foreach ($facebookPixelSession as $facebookPixel) {
                $safeName = json_encode((string) ($facebookPixel['name'] ?? ''), $jsonFlags) ?: '""';
                $safeParams = json_encode($facebookPixel['parameters'] ?? [], $jsonFlags) ?: '{}';
                $pixelCode .= "fbq('track', {$safeName}, {$safeParams});";
            }
            session()->forget('facebookPixelSession');
            if ($this->cspNonceCallback) {
                $nonce = htmlspecialchars((string) call_user_func($this->cspNonceCallback), ENT_QUOTES, 'UTF-8');
                return "<script nonce=\"{$nonce}\">" . $pixelCode . "</script>";
            }
            return "<script>" . $pixelCode . "</script>";
        }
        
        return "";
    }
    
    /**
     * @param $eventName
     * @param array $parameters
     */
    public function createEvent($eventName, $parameters = [])
    {
        $facebookPixelSession = session('facebookPixelSession');
        $facebookPixelSession = !$facebookPixelSession ? [] : $facebookPixelSession;
        $facebookPixel = [
            "name"       => $eventName,
            "parameters" => $parameters,
        ];
        array_push($facebookPixelSession, $facebookPixel);
        session(['facebookPixelSession' => $facebookPixelSession]);
    }

    /**
     * Sends a server-side Meta Conversions API (CAPI) event with automatic SHA-256 PII hashing
     * and KVKK/GDPR consent enforcement.
     */
    public function sendCapiEvent(
        string $eventName,
        array $userData = [],
        array $customData = [],
        ?string $accessToken = null,
        ?string $eventId = null,
        bool $consentGranted = true,
        string $apiVersion = 'v21.0'
    ): array {
        if (!$this->enabled || !$consentGranted || empty($this->id)) {
            return ['sent' => false, 'reason' => 'disabled_or_no_consent'];
        }

        $token = $accessToken ?: (function_exists('config') ? (string) config('facebook-pixel.capi_access_token', '') : '');
        if ($token === '') {
            return ['sent' => false, 'reason' => 'missing_access_token'];
        }

        $hashedUser = self::hashCapiUserData($userData);
        $event = [
            'event_name' => $eventName,
            'event_time' => time(),
            'action_source' => 'website',
            'user_data' => $hashedUser,
            'custom_data' => $customData,
        ];
        if ($eventId !== null && $eventId !== '') {
            $event['event_id'] = $eventId;
        }

        $url = sprintf(
            'https://graph.facebook.com/%s/%s/events?access_token=%s',
            rawurlencode($apiVersion),
            rawurlencode((string) $this->id),
            rawurlencode($token)
        );

        $ch = curl_init($url);
        if ($ch === false) {
            return ['sent' => false, 'reason' => 'curl_init_failed'];
        }
        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => 3,
            CURLOPT_TIMEOUT => 5,
            CURLOPT_HTTPHEADER => ['Content-Type: application/json'],
            CURLOPT_POSTFIELDS => json_encode(['data' => [$event]]),
        ]);
        $body = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        return [
            'sent' => $status >= 200 && $status < 300,
            'status' => $status,
            'response' => is_string($body) ? json_decode($body, true) : null,
        ];
    }

    /**
     * Normalizes and SHA-256 hashes Meta CAPI PII fields (em, ph, fn, ln, ct, st, zp, country).
     */
    public static function hashCapiUserData(array $userData): array
    {
        $hashable = ['em', 'ph', 'fn', 'ln', 'ct', 'st', 'zp', 'country'];
        $out = [];
        foreach ($userData as $k => $v) {
            if ($v === null || $v === '') {
                continue;
            }
            if (in_array($k, $hashable, true) && is_string($v)) {
                $norm = strtolower(trim($v));
                if ($k === 'ph') {
                    $norm = preg_replace('/[^0-9]/', '', $norm) ?? '';
                }
                // Avoid double-hashing already 64-hex SHA-256 strings
                $out[$k] = preg_match('/^[a-f0-9]{64}$/', $norm) ? $norm : hash('sha256', $norm);
            } else {
                $out[$k] = $v;
            }
        }
        return $out;
    }
}