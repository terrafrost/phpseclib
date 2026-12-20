<?php

/**
 * OpenSSH security key (FIDO / U2F) private key
 *
 * The actual private key lives on the authenticator and never leaves it. What OpenSSH calls the private key is the
 * public key plus some flags and a key handle that the authenticator uses to identify the key (PROTOCOL.u2f notes that
 * it's common for hardware to derive the private key from the key handle). As such, these keys can be loaded, inspected and saved but they can't sign.
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 * @link      https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f
 */

declare(strict_types=1);

namespace phpseclib4\Crypt\SK;

use phpseclib4\Crypt\{Common, SK};
use phpseclib4\Exception\{BadMethodCallException, UnsupportedValueException};
use phpseclib4\File\Common\Signable;

/**
 * OpenSSH security key (FIDO / U2F) private key
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
final class PrivateKey extends SK implements Common\PrivateKey
{
    use Common\Traits\PasswordProtected;

    /**
     * Flags
     *
     * PROTOCOL.u2f doesn't define the values of the flags. These come from sk-api.h, which defines the interface
     * between OpenSSH and security key middleware. The first two correspond to the UP and UV bits of the
     * authenticator data flags in CTAP2 / WebAuthn.
     *
     * @link https://github.com/openssh/openssh-portable/blob/master/sk-api.h
     */
    public const USER_PRESENCE_REQUIRED = 0x01;
    public const USER_VERIFICATION_REQUIRED = 0x04;
    public const FORCE_OPERATION = 0x10;
    public const RESIDENT_KEY = 0x20;

    /**
     * Flags
     */
    protected int $flags;

    /**
     * Key handle
     */
    protected string $keyHandle;

    /**
     * Reserved
     *
     * OpenSSH always writes an empty string here but whatever was loaded is preserved
     */
    protected string $reserved;

    /**
     * Create a signature
     *
     * Signing requires talking to the authenticator, which isn't supported
     */
    public function sign(string|Signable $source): string|array
    {
        throw new BadMethodCallException('Security key private keys can only sign via the authenticator, which is not currently supported');
    }

    /**
     * Returns the public key
     */
    public function getPublicKey(): PublicKey
    {
        $new = new PublicKey();
        $new->type = $this->type;
        $new->application = $this->application;
        $new->key = $this->key;
        $new->format = $this->format;

        return $new;
    }

    /**
     * Returns the flags
     *
     * Compare against the USER_PRESENCE_REQUIRED, USER_VERIFICATION_REQUIRED, FORCE_OPERATION and RESIDENT_KEY
     * constants. eg. ($key->getFlags() & PrivateKey::USER_PRESENCE_REQUIRED) != 0
     */
    public function getFlags(): int
    {
        return $this->flags;
    }

    /**
     * Returns the key handle
     *
     * This is an opaque value that only means something to the authenticator that created it
     */
    public function getKeyHandle(): string
    {
        return $this->keyHandle;
    }

    /**
     * Returns the private key
     *
     * Only the OpenSSH format supports security key private keys
     */
    public function toString(string $type = 'OpenSSH', array $options = []): string
    {
        try {
            $format = self::validatePlugin('Keys', $type, 'savePrivateKey');
        } catch (UnsupportedValueException $e) {
            throw new UnsupportedValueException("$type does not support security key private keys", 0, $e);
        }

        return $format::savePrivateKey(
            $this->type,
            $this->key,
            $this->application,
            $this->flags,
            $this->keyHandle,
            $this->reserved,
            $this->password,
            $options
        );
    }
}
