<?php
/**
 * Ed25519 verifier for a plugin release's shipped file manifest.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Integrity;

defined( 'ABSPATH' ) || exit;

/**
 * Verifies the detached Ed25519 signature a build puts next to `data/file-hashes.php`, so a
 * premium plugin's own shipped manifest can be trusted as the authoritative list of what the
 * vendor released — the role WordPress.org's checksum API plays for a hosted plugin.
 *
 * Why the signature matters: a manifest alone is self-attesting. Anything able to edit a file
 * inside the plugin folder can edit the manifest beside it, so an unsigned manifest proves
 * nothing against a deliberate attacker. The signing key never leaves the build machine, so a
 * valid signature means the file list really is the one that was built and released — a
 * compromise of the licence server or the download channel cannot forge one.
 *
 * Keys are resolved per slug and are baked in below. They are deliberately *not* filterable:
 * a plugin registering the key for its own manifest would simply re-create the self-attestation
 * hole one layer up (edit the files, sign with a key of your choosing, register that key), which
 * looks like cryptography while proving nothing. Trust in a manifest must be anchored somewhere
 * the verified plugin cannot write. The per-slug shape is what keeps a signed third-party
 * premium plugin possible later, through an anchor that is not the plugin itself.
 */
final class ReleaseSignature {

	/**
	 * Trusted release keys, by plugin slug.
	 *
	 * `key` is the base64 raw 32-byte Ed25519 public key of the build that signs that plugin's
	 * manifest. A public key is designed to ship: it can only verify, never sign. The private
	 * half lives on the build machine and nowhere else — in particular not on the licence
	 * server, unlike the threat-intel feed key.
	 *
	 * `floor` is the first release built with signing. Below it a missing signature is normal
	 * history, not evidence; at or above it a missing signature means something removed it, so
	 * it is reported. Without this, every already-published release would be flagged the day
	 * verification shipped — and accepting "unsigned" forever would let an attacker silence
	 * verification just by deleting the `.sig`.
	 *
	 * @var array<string, array{key:string,floor:string}>
	 */
	private const KEYS = array(
		'loyal-security'     => array(
			'key'   => 'oNZpSR8enTmsNDUSGs9L2KKYXaxfSH3XxBhxmCQ2w40=',
			'floor' => '1.5.5',
		),
		'loyal-security-pro' => array(
			'key'   => 'oNZpSR8enTmsNDUSGs9L2KKYXaxfSH3XxBhxmCQ2w40=',
			'floor' => '1.11.2',
		),
	);

	/** Signature file shipped beside the manifest, relative to the plugin folder. */
	public const SIGNATURE_FILE = 'data/file-hashes.sig';

	/**
	 * Whether this host can verify Ed25519 at all.
	 *
	 * libsodium is bundled with PHP 7.2+, but a host can still disable it. When it is missing
	 * nothing is treated as tampered on that basis: an unverifiable signature and a forged one
	 * are indistinguishable here, and crying tamper on every premium plugin because a server
	 * lacks an extension would be a false alarm on every scan.
	 */
	public static function available(): bool {
		return function_exists( 'sodium_crypto_sign_verify_detached' );
	}

	/** Whether a release key is known for a slug. */
	public static function known( string $slug ): bool {
		return '' !== self::key_for( $slug );
	}

	/**
	 * The trusted base64 public key for a slug, '' when none is known.
	 *
	 * `LOYALSEC_RELEASE_PUBKEY` overrides the key for every slug, which exists for key rotation
	 * (and for a self-built copy of the plugins): a site can be told the new key before the
	 * release that bakes it in has reached it. Same escape hatch the feed verifier has.
	 */
	public static function key_for( string $slug ): string {
		if ( ! isset( self::KEYS[ $slug ] ) ) {
			return '';
		}
		if ( defined( 'LOYALSEC_RELEASE_PUBKEY' ) && '' !== (string) LOYALSEC_RELEASE_PUBKEY ) {
			return (string) LOYALSEC_RELEASE_PUBKEY;
		}
		return self::KEYS[ $slug ]['key'];
	}

	/**
	 * Whether a version of this plugin is expected to carry a signature.
	 *
	 * @param string $slug    Plugin slug.
	 * @param string $version Version read from the installed plugin's header.
	 */
	public static function expects_signature( string $slug, string $version ): bool {
		if ( ! isset( self::KEYS[ $slug ] ) || '' === $version ) {
			return false;
		}
		return version_compare( $version, self::KEYS[ $slug ]['floor'], '>=' );
	}

	/**
	 * Verify a detached signature over exact bytes.
	 *
	 * @param string $slug    Plugin slug the signature belongs to.
	 * @param string $payload Raw bytes that were signed (the manifest file as it sits on disk).
	 * @param string $sig_b64 Base64 of the 64-byte detached signature.
	 */
	public static function verify( string $slug, string $payload, string $sig_b64 ): bool {
		if ( ! self::available() ) {
			return false;
		}

		$key_b64 = self::key_for( $slug );
		if ( '' === $key_b64 ) {
			return false;
		}

		$public_key = base64_decode( $key_b64, true );
		if ( false === $public_key || SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES !== strlen( $public_key ) ) {
			return false;
		}

		$signature = base64_decode( trim( $sig_b64 ), true );
		if ( false === $signature || SODIUM_CRYPTO_SIGN_BYTES !== strlen( $signature ) ) {
			return false;
		}

		return sodium_crypto_sign_verify_detached( $signature, $payload, $public_key );
	}
}
