<?php
/**
 * Plugin Name:       Compromise Scanner for wp2shell
 * Plugin URI:        https://github.com/eyesecurity/wp2shell-compromise-scanner-plugin
 * Description:       Read-only forensic scanner that inspects the database and plugin directory for artifacts left by the WordPress core exploit chain tracked as CVE-2026-63030 and CVE-2026-60137. It reports a scored verdict on its own screen and changes nothing on the site.
 * Version:           1.1.0
 * Requires at least: 5.6
 * Requires PHP:      7.2
 * Author:            Eye Security
 * Author URI:        https://www.eye.security/
 * License:           GPL-3.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-3.0.html
 * Text Domain:       compromise-scanner-for-wp2shell
 *
 * @package CompromiseScannerForWp2shell
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'WP2SHELL_SCAN_VERSION', '1.1.0' );
define( 'WP2SHELL_SCAN_SLUG', 'compromise-scanner-for-wp2shell' );
define( 'WP2SHELL_SCAN_OPTION', 'wp2shell_scan_result' );

/**
 * Classify the running core version against the wp2shell fix releases.
 *
 * Affected branches (fixed in 6.8.6 / 6.9.5 / 7.0.2): 6.8.0-6.8.5, 6.9.0-6.9.4, 7.0.0-7.0.1.
 * This is reported as its own status, kept separate from the forensic verdict: "vulnerable" means
 * the fix is not present (independent of whether the site was ever exploited); "patched" means it is.
 *
 * @return array{status:string,version:string,affected:bool}
 */
function wp2shell_scan_version_status() {
	$version = isset( $GLOBALS['wp_version'] ) ? (string) $GLOBALS['wp_version'] : '';
	$base    = preg_replace( '/[^0-9.].*$/', '', $version );
	if ( '' === $base ) {
		return array( 'status' => 'unknown', 'version' => $version, 'affected' => false );
	}
	$affected = ( version_compare( $base, '6.8.0', '>=' ) && version_compare( $base, '6.8.6', '<' ) )
		|| ( version_compare( $base, '6.9.0', '>=' ) && version_compare( $base, '6.9.5', '<' ) )
		|| ( version_compare( $base, '7.0.0', '>=' ) && version_compare( $base, '7.0.2', '<' ) );
	if ( $affected ) {
		$status = 'vulnerable';
	} elseif ( version_compare( $base, '6.8.0', '<' ) ) {
		// Predates the tracked/backported branches — unsupported; cannot confirm, recommend upgrading.
		$status = 'unknown';
	} else {
		$status = 'patched';
	}
	return array( 'status' => $status, 'version' => $version, 'affected' => $affected );
}

/**
 * Whether the running core is in the affected wp2shell range (fix not present).
 *
 * @return bool
 */
function wp2shell_scan_core_vulnerable() {
	$s = wp2shell_scan_version_status();
	return ! empty( $s['affected'] );
}

/**
 * Clear any cached verdict on (re)activation so a fresh install never shows stale results.
 */
register_activation_hook( __FILE__, function () {
	delete_option( WP2SHELL_SCAN_OPTION );
} );

/**
 * Run the read-only forensic scan.
 *
 * Each indicator carries a severity (for presentation) and a weight (for the score).
 * Verdict thresholds: score >= 50 "compromised", >= 25 "review", otherwise "clean".
 * The scan only reads; it never writes to posts, users, or files.
 *
 * @param bool $force Re-scan even if a cached result exists.
 * @return array
 */
function wp2shell_scan_scan( $force = false ) {
	if ( ! $force ) {
		$cached = get_option( WP2SHELL_SCAN_OPTION );
		// Serve the cached verdict only if it is fresh (under 24h); otherwise re-scan.
		if ( is_array( $cached ) && isset( $cached['score'], $cached['ran'] ) && ( time() - (int) $cached['ran'] ) < DAY_IN_SECONDS ) {
			return $cached;
		}
	}

	global $wpdb;
	// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- A forensic scanner must read the live database directly; the whole result is cached in the WP2SHELL_SCAN_OPTION option, so this does not run on every page load.
	$disclosure = '2026-07-17 00:00:00';
	$result     = array(
		'ran'     => time(),
		'score'   => 0,
		'version' => isset( $GLOBALS['wp_version'] ) ? (string) $GLOBALS['wp_version'] : '',
		'items'   => array(),
	);
	$add = function ( $label, $severity, $points, $detail, $hit ) use ( &$result ) {
		if ( $hit ) {
			$result['score'] += $points;
		}
		$result['items'][] = array(
			'label'    => $label,
			'severity' => $severity,
			'points'   => $points,
			'detail'   => $detail,
			'hit'      => (bool) $hit,
		);
	};
	$host = (string) wp_parse_url( home_url(), PHP_URL_HOST );

	/* oembed_cache artifacts — the write primitive the chain relies on. */
	$oc_total  = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type='oembed_cache'" );
	$oc_since  = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type='oembed_cache' AND post_date >= %s", $disclosure ) );
	$oc_before = max( 0, $oc_total - $oc_since );
	$like_host = '%' . $wpdb->esc_like( $host ) . '%';
	$oc_loop   = (int) $wpdb->get_var( $wpdb->prepare(
		"SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type='oembed_cache' AND (post_content LIKE %s OR guid LIKE %s OR post_content LIKE %s)",
		$like_host,
		$like_host,
		'%/wp-json%'
	) );
	$add( __( 'oembed_cache entries referencing this site (loopback)', 'compromise-scanner-for-wp2shell' ), 'high', 25, (string) $oc_loop, $oc_loop > 0 );
	$add( __( 'Exactly three oembed_cache entries (the exploit seeds three)', 'compromise-scanner-for-wp2shell' ), 'medium', 15, (string) $oc_total, 3 === $oc_total );
	$add( __( 'oembed_cache entries created on or after the disclosure date', 'compromise-scanner-for-wp2shell' ), 'medium', 20, (string) $oc_since, $oc_since > 0 );
	$add( __( 'oembed_cache entries created before the disclosure date', 'compromise-scanner-for-wp2shell' ), 'low', 10, (string) $oc_before, $oc_before > 0 );

	/* Object-graph poisoning artifacts. */
	$pg_parent = (int) $wpdb->get_var(
		"SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type IN ('customize_changeset','nav_menu_item','request') AND post_parent >= 1000000"
	);
	$add( __( 'Posts with an implausibly high parent ID (>= 1,000,000)', 'compromise-scanner-for-wp2shell' ), 'high', 20, (string) $pg_parent, $pg_parent > 0 );
	$pg_name = (int) $wpdb->get_var(
		"SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type IN ('customize_changeset','nav_menu_item','request','oembed_cache')
		 AND (post_title IN ('trigger','nav','parse','changeset','seed') OR post_name IN ('trigger','nav','parse','changeset','seed'))"
	);
	$add( __( 'Posts using known proof-of-concept titles or slugs', 'compromise-scanner-for-wp2shell' ), 'high', 20, (string) $pg_name, $pg_name > 0 );
	$cc = (int) $wpdb->get_var( $wpdb->prepare(
		"SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type='customize_changeset' AND post_date >= %s",
		$disclosure
	) );
	$add( __( 'customize_changeset entries created on or after disclosure', 'compromise-scanner-for-wp2shell' ), 'medium', 15, (string) $cc, $cc > 0 );

	/* Account artifacts. */
	$wp2_logins = $wpdb->get_col( "SELECT user_login FROM {$wpdb->users} WHERE user_login LIKE 'wp2\\_%'" );
	$add( __( 'Accounts using the wp2_ login prefix (exploit default)', 'compromise-scanner-for-wp2shell' ), 'critical', 25, $wp2_logins ? implode( ', ', $wp2_logins ) : '', ! empty( $wp2_logins ) );
	$wp2_emails = $wpdb->get_col( "SELECT user_email FROM {$wpdb->users} WHERE user_email LIKE '%@wp2shell.invalid'" );
	$add( __( 'Accounts using an @wp2shell.invalid email (exploit default)', 'compromise-scanner-for-wp2shell' ), 'critical', 20, $wp2_emails ? implode( ', ', $wp2_emails ) : '', ! empty( $wp2_emails ) );
	$founder = (int) $wpdb->get_var( "SELECT MIN(ID) FROM {$wpdb->users}" );
	// Administrators only: the exploit creates an admin, and counting every registration would
	// flag ordinary subscriber sign-ups on sites with open registration.
	$new_admins = (int) $wpdb->get_var( $wpdb->prepare(
		"SELECT COUNT(DISTINCT u.ID) FROM {$wpdb->users} u
		 INNER JOIN {$wpdb->usermeta} m ON m.user_id = u.ID
		 WHERE u.user_registered >= %s AND u.ID > %d AND m.meta_key = %s AND m.meta_value LIKE %s",
		$disclosure,
		$founder,
		$wpdb->get_blog_prefix() . 'capabilities',
		'%' . $wpdb->esc_like( '"administrator"' ) . '%'
	) );
	$add( __( 'Non-founder administrator accounts registered on or after disclosure', 'compromise-scanner-for-wp2shell' ), 'high', 25, (string) $new_admins, $new_admins > 0 );

	/* Deleted-admin ghosts. */
	$orphaned = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->usermeta} m LEFT JOIN {$wpdb->users} u ON u.ID=m.user_id WHERE u.ID IS NULL" );
	$add( __( 'Orphaned user metadata from deleted accounts', 'compromise-scanner-for-wp2shell' ), 'medium', 15, (string) $orphaned, $orphaned > 0 );
	$max_id = (int) $wpdb->get_var( "SELECT MAX(ID) FROM {$wpdb->users}" );
	$count  = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->users}" );
	$auto   = (int) $wpdb->get_var( $wpdb->prepare( "SELECT AUTO_INCREMENT FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s", $wpdb->users ) );
	$gap    = ( $max_id - $count ) + ( $auto > 0 ? max( 0, $auto - 1 - $max_id ) : 0 );
	// Two guards against environmental gaps: (1) on shared-user-table installs (multisite
	// networks, CUSTOM_USER_TABLE, platform hosts such as WordPress.com) IDs are allocated
	// platform-wide, so gaps carry no signal for this site; (2) the exploit's create-then-delete
	// leaves only a handful of missing IDs, so a gap that dwarfs the account count points to
	// imports, spam cleanup, or shared hosting rather than an attack.
	$shared_users = is_multisite() || defined( 'CUSTOM_USER_TABLE' );
	$plausible    = ! $shared_users && $gap > 0 && $gap <= 10 * max( 10, $count );
	if ( $shared_users ) {
		$gap_detail = __( 'Not evaluated: the user table is shared across sites (multisite or platform hosting), so ID gaps are expected here.', 'compromise-scanner-for-wp2shell' );
	} elseif ( $gap > 0 && ! $plausible ) {
		/* translators: 1: number of missing IDs, 2: user count. */
		$gap_detail = sprintf( __( '%1$d missing IDs vs %2$d accounts — far too large for create-then-delete; typical of platform hosting, imports, or bulk cleanup, so not counted.', 'compromise-scanner-for-wp2shell' ), $gap, $count );
	} elseif ( $gap > 0 ) {
		/* translators: 1: number of missing IDs, 2: AUTO_INCREMENT value, 3: highest user ID, 4: user count. */
		$gap_detail = sprintf( __( '%1$d missing (auto_increment %2$d, max ID %3$d, %4$d accounts)', 'compromise-scanner-for-wp2shell' ), $gap, $auto, $max_id, $count );
	} else {
		$gap_detail = '';
	}
	// Weak on its own (legitimate user deletions and imports also leave gaps), so it carries
	// little weight and only corroborates stronger indicators.
	$add( __( 'Gap in user IDs, consistent with create-then-delete', 'compromise-scanner-for-wp2shell' ), 'low', 5, $gap_detail, $plausible );

	/* Webshell plugin directories or loose files. */
	$shells = array();
	if ( defined( 'WP_PLUGIN_DIR' ) ) {
		$shells = array_merge(
			(array) glob( WP_PLUGIN_DIR . '/wp2shell_*', GLOB_ONLYDIR ),
			(array) glob( WP_PLUGIN_DIR . '/wp2shell_*.php' )
		);
	}
	$add( __( 'Webshell plugin files or directories (wp2shell_*)', 'compromise-scanner-for-wp2shell' ), 'critical', 30, $shells ? implode( ', ', array_map( 'basename', $shells ) ) : '', ! empty( $shells ) );
	// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

	if ( $result['score'] >= 50 ) {
		$result['verdict'] = 'compromised';
	} elseif ( $result['score'] >= 25 ) {
		$result['verdict'] = 'review';
	} else {
		$result['verdict'] = 'clean';
	}

	update_option( WP2SHELL_SCAN_OPTION, $result, false );
	return $result;
}

/**
 * Presentation metadata for a verdict.
 *
 * @param string $verdict Verdict key.
 * @return array
 */
function wp2shell_scan_verdict_meta( $verdict ) {
	$map = array(
		'compromised' => array(
			'label' => __( 'Multiple indicators matched', 'compromise-scanner-for-wp2shell' ),
			'badge' => __( 'Multiple indicators', 'compromise-scanner-for-wp2shell' ),
			'color' => '#b32d2e',
			'note'  => __( 'Several checks matched. This is worth looking into, but it is not confirmation of a breach on its own — the same artifacts can have legitimate causes. Go through the matched checks below with your webmaster before taking any action.', 'compromise-scanner-for-wp2shell' ),
		),
		'review'      => array(
			'label' => __( 'Some indicators matched', 'compromise-scanner-for-wp2shell' ),
			'badge' => __( 'Some indicators', 'compromise-scanner-for-wp2shell' ),
			'color' => '#bd8600',
			'note'  => __( 'A few checks matched. Individually these often have ordinary explanations — for example recent embeds, a newly added administrator, or a routine user deletion. This is not evidence of a breach on its own.', 'compromise-scanner-for-wp2shell' ),
		),
		'clean'       => array(
			'label' => __( 'No indicators matched', 'compromise-scanner-for-wp2shell' ),
			'badge' => __( 'No indicators', 'compromise-scanner-for-wp2shell' ),
			'color' => '#1a7f37',
			'note'  => __( 'None of the checks matched. This does not by itself prove the site is safe — a careful attacker can remove traces, and other attacks leave different evidence.', 'compromise-scanner-for-wp2shell' ),
		),
	);
	return isset( $map[ $verdict ] ) ? $map[ $verdict ] : $map['clean'];
}

/**
 * Presentation metadata for a severity level.
 *
 * @param string $severity Severity key.
 * @return array
 */
function wp2shell_scan_severity_meta( $severity ) {
	$map = array(
		'critical' => array( 'label' => __( 'Critical', 'compromise-scanner-for-wp2shell' ), 'color' => '#b32d2e' ),
		'high'     => array( 'label' => __( 'High', 'compromise-scanner-for-wp2shell' ), 'color' => '#d63638' ),
		'medium'   => array( 'label' => __( 'Medium', 'compromise-scanner-for-wp2shell' ), 'color' => '#bd8600' ),
		'low'      => array( 'label' => __( 'Low', 'compromise-scanner-for-wp2shell' ), 'color' => '#646970' ),
	);
	return isset( $map[ $severity ] ) ? $map[ $severity ] : $map['low'];
}

/**
 * Assemble everything the scan knows into one machine-readable export payload.
 *
 * @param array $result  Scan result from wp2shell_scan_scan().
 * @param array $vstatus Version status from wp2shell_scan_version_status().
 * @return array
 */
function wp2shell_scan_export_payload( $result, $vstatus ) {
	return array(
		'generator'      => 'compromise-scanner-for-wp2shell/' . WP2SHELL_SCAN_VERSION,
		'generated_utc'  => gmdate( 'Y-m-d\TH:i:s\Z' ),
		'site'           => home_url(),
		'wordpress'      => isset( $GLOBALS['wp_version'] ) ? (string) $GLOBALS['wp_version'] : '',
		'php'            => PHP_VERSION,
		'multisite'      => is_multisite(),
		'version_status' => $vstatus,
		'thresholds'     => array(
			'review'      => 25,
			'compromised' => 50,
		),
		'scan'           => $result,
	);
}

/**
 * Render the export payload as a plain-text report (matched checks first).
 *
 * @param array $payload Export payload from wp2shell_scan_export_payload().
 * @return string
 */
function wp2shell_scan_export_text( $payload ) {
	$scan    = $payload['scan'];
	$verdict = isset( $scan['verdict'] ) ? $scan['verdict'] : 'clean';
	$vmeta   = wp2shell_scan_verdict_meta( $verdict );
	$order   = array( 'critical' => 0, 'high' => 1, 'medium' => 2, 'low' => 3 );
	$items   = isset( $scan['items'] ) ? $scan['items'] : array();
	usort( $items, function ( $a, $b ) use ( $order ) {
		if ( $a['hit'] !== $b['hit'] ) {
			return $a['hit'] ? -1 : 1;
		}
		$oa = isset( $order[ $a['severity'] ] ) ? $order[ $a['severity'] ] : 9;
		$ob = isset( $order[ $b['severity'] ] ) ? $order[ $b['severity'] ] : 9;
		return $oa <=> $ob;
	} );

	$lines   = array();
	$lines[] = 'Compromise Scanner for wp2shell - forensic scan report';
	$lines[] = str_repeat( '=', 54 );
	$lines[] = 'Generated (UTC): ' . $payload['generated_utc'];
	$lines[] = 'Site:            ' . $payload['site'];
	$lines[] = 'WordPress:       ' . $payload['wordpress'] . ' (version status: ' . $payload['version_status']['status'] . ')';
	$lines[] = 'PHP:             ' . $payload['php'];
	$lines[] = 'Plugin:          ' . WP2SHELL_SCAN_VERSION;
	$lines[] = 'Scan ran (UTC):  ' . ( isset( $scan['ran'] ) ? gmdate( 'Y-m-d H:i:s', (int) $scan['ran'] ) : '-' );
	$lines[] = 'Verdict:         ' . $vmeta['badge'];
	$lines[] = 'Score:           ' . ( isset( $scan['score'] ) ? (int) $scan['score'] : 0 ) . ' (Some indicators at 25, Multiple indicators at 50)';
	$lines[] = '';
	$lines[] = 'Findings (matched first):';
	foreach ( $items as $item ) {
		$lines[] = sprintf(
			'[%s] %-8s %2d pts  %s%s',
			$item['hit'] ? 'MATCHED' : '  --   ',
			strtoupper( $item['severity'] ),
			(int) $item['points'],
			$item['label'],
			'' !== $item['detail'] ? ' -- ' . $item['detail'] : ''
		);
	}
	$lines[] = '';
	$lines[] = 'Matched checks are not proof of a breach: each can have an ordinary cause and must be';
	$lines[] = 'verified individually. An all-clear result is not a guarantee either. This report is';
	$lines[] = 'best-effort and does not replace a proper investigation.';
	return implode( "\n", $lines ) . "\n";
}

/**
 * Handle the "Export report" action (nonce-protected): stream the current scan result
 * as a zip archive (scan-report.json + scan-report.txt), or as plain JSON when
 * ZipArchive is unavailable. The zip is built in a wp_tempnam() temp file that is
 * deleted in the same request — the export never writes site data.
 */
add_action( 'admin_post_wp2shell_scan_export', function () {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'You do not have permission to export this report.', 'compromise-scanner-for-wp2shell' ) );
	}
	check_admin_referer( 'wp2shell_scan_export' );

	$payload = wp2shell_scan_export_payload( wp2shell_scan_scan( false ), wp2shell_scan_version_status() );
	$json    = (string) wp_json_encode( $payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES );
	$host    = (string) wp_parse_url( home_url(), PHP_URL_HOST );
	$base    = sanitize_file_name( 'wp2shell-scan-report_' . $host . '_' . gmdate( 'Ymd-His' ) );

	nocache_headers();

	if ( class_exists( 'ZipArchive' ) ) {
		if ( ! function_exists( 'wp_tempnam' ) || ! function_exists( 'WP_Filesystem' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		$tmp = wp_tempnam( $base );
		$zip = new ZipArchive();
		if ( $tmp && true === $zip->open( $tmp, ZipArchive::OVERWRITE ) ) {
			$zip->addFromString( $base . '/scan-report.json', $json );
			$zip->addFromString( $base . '/scan-report.txt', wp2shell_scan_export_text( $payload ) );
			$zip->close();
			WP_Filesystem();
			global $wp_filesystem;
			$data = $wp_filesystem ? $wp_filesystem->get_contents( $tmp ) : false;
			wp_delete_file( $tmp );
			if ( false !== $data && '' !== $data ) {
				header( 'Content-Type: application/zip' );
				header( 'Content-Disposition: attachment; filename="' . $base . '.zip"' );
				header( 'Content-Length: ' . strlen( $data ) );
				echo $data; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Binary zip payload for a file download; escaping would corrupt it.
				exit;
			}
		} elseif ( $tmp ) {
			wp_delete_file( $tmp );
		}
	}

	// Fallback: ZipArchive missing or the archive could not be written — serve the JSON directly.
	header( 'Content-Type: application/json; charset=utf-8' );
	header( 'Content-Disposition: attachment; filename="' . $base . '.json"' );
	echo $json; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- JSON file download produced by wp_json_encode(); escaping would corrupt it.
	exit;
} );

/**
 * Register the admin menu entry.
 */
add_action( 'admin_menu', function () {
	$hook = add_menu_page(
		__( 'Compromise Scanner for wp2shell', 'compromise-scanner-for-wp2shell' ),
		__( 'wp2shell Scanner', 'compromise-scanner-for-wp2shell' ),
		'manage_options',
		WP2SHELL_SCAN_SLUG,
		'wp2shell_scan_render_page',
		'dashicons-shield',
		81
	);
	// Run the first scan lazily when the page is opened, not on every admin load.
	add_action( 'load-' . $hook, function () {
		if ( false === get_option( WP2SHELL_SCAN_OPTION ) ) {
			wp2shell_scan_scan( true );
		}
	} );
} );

/**
 * Handle the "Run scan" action (nonce-protected).
 */
add_action( 'admin_post_wp2shell_scan_rescan', function () {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'You do not have permission to run this scan.', 'compromise-scanner-for-wp2shell' ) );
	}
	check_admin_referer( 'wp2shell_scan_rescan' );
	wp2shell_scan_scan( true );
	wp_safe_redirect( add_query_arg(
		array( 'page' => WP2SHELL_SCAN_SLUG, 'scanned' => '1' ),
		admin_url( 'admin.php' )
	) );
	exit;
} );

/**
 * Handle the self-destruct action (deactivate and delete this plugin's files).
 */
add_action( 'admin_post_wp2shell_scan_selfdestruct', function () {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'You do not have permission to remove this plugin.', 'compromise-scanner-for-wp2shell' ) );
	}
	check_admin_referer( 'wp2shell_scan_selfdestruct' );
	delete_option( WP2SHELL_SCAN_OPTION );

	if ( ! function_exists( 'deactivate_plugins' ) ) {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
	}
	deactivate_plugins( plugin_basename( __FILE__ ) );

	if ( ! function_exists( 'WP_Filesystem' ) ) {
		require_once ABSPATH . 'wp-admin/includes/file.php';
	}
	WP_Filesystem();
	global $wp_filesystem;
	$dir        = dirname( __FILE__ );
	$in_plugins = defined( 'WP_PLUGIN_DIR' ) && 0 === strpos( $dir, WP_PLUGIN_DIR ) && $dir !== WP_PLUGIN_DIR;
	if ( $wp_filesystem && $in_plugins ) {
		$removed = $wp_filesystem->delete( $dir, true );
	} elseif ( $wp_filesystem ) {
		$removed = $wp_filesystem->delete( __FILE__ );
	} else {
		$removed = false;
	}
	wp_safe_redirect( add_query_arg( 'wp2shell_scan_removed', $removed ? '1' : '0', admin_url() ) );
	exit;
} );

/**
 * Surface a single, actionable admin notice only when the last scan found compromise
 * indicators. Routine "clean"/"review" states stay on the scanner screen.
 */
add_action( 'admin_notices', function () {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}
	$screen = get_current_screen();
	if ( $screen && false !== strpos( (string) $screen->id, WP2SHELL_SCAN_SLUG ) ) {
		return; // Don't duplicate the banner on our own page.
	}
	$result = get_option( WP2SHELL_SCAN_OPTION );
	if ( ! is_array( $result ) || empty( $result['verdict'] ) || 'compromised' !== $result['verdict'] ) {
		return;
	}
	printf(
		'<div class="notice notice-warning"><p><strong>%1$s</strong> %2$s <a href="%3$s">%4$s</a></p></div>',
		esc_html__( 'Compromise Scanner for wp2shell:', 'compromise-scanner-for-wp2shell' ),
		esc_html__( 'the last scan matched several checks. This is not confirmation of a breach — please review them.', 'compromise-scanner-for-wp2shell' ),
		esc_url( admin_url( 'admin.php?page=' . WP2SHELL_SCAN_SLUG ) ),
		esc_html__( 'Open the report', 'compromise-scanner-for-wp2shell' )
	);
} );

/**
 * Render the scanner screen.
 */
function wp2shell_scan_render_page() {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}
	$result       = wp2shell_scan_scan( false );
	$verdict      = isset( $result['verdict'] ) ? $result['verdict'] : 'clean';
	$vmeta        = wp2shell_scan_verdict_meta( $verdict );
	$score        = isset( $result['score'] ) ? (int) $result['score'] : 0;
	$ran          = isset( $result['ran'] ) ? (int) $result['ran'] : 0;
	$core_version = isset( $result['version'] ) ? $result['version'] : '';
	$vstatus      = wp2shell_scan_version_status();
	$affected     = ! empty( $vstatus['affected'] );
	$vstatus_meta = array(
		'vulnerable' => array( 'label' => __( 'Vulnerable', 'compromise-scanner-for-wp2shell' ), 'color' => '#b32d2e' ),
		'patched'    => array( 'label' => __( 'Patched', 'compromise-scanner-for-wp2shell' ), 'color' => '#1a7f37' ),
		'unknown'    => array( 'label' => __( 'Unknown', 'compromise-scanner-for-wp2shell' ), 'color' => '#646970' ),
	);
	$vm = isset( $vstatus_meta[ $vstatus['status'] ] ) ? $vstatus_meta[ $vstatus['status'] ] : $vstatus_meta['unknown'];

	// Order findings: matched first, then by severity weight.
	$order = array( 'critical' => 0, 'high' => 1, 'medium' => 2, 'low' => 3 );
	$items = isset( $result['items'] ) ? $result['items'] : array();
	usort( $items, function ( $a, $b ) use ( $order ) {
		if ( $a['hit'] !== $b['hit'] ) {
			return $a['hit'] ? -1 : 1;
		}
		$oa = isset( $order[ $a['severity'] ] ) ? $order[ $a['severity'] ] : 9;
		$ob = isset( $order[ $b['severity'] ] ) ? $order[ $b['severity'] ] : 9;
		return $oa <=> $ob;
	} );
	$matched = count( array_filter( $items, function ( $i ) {
		return $i['hit'];
	} ) );

	$rescan_url = wp_nonce_url( admin_url( 'admin-post.php?action=wp2shell_scan_rescan' ), 'wp2shell_scan_rescan' );
	$export_url = wp_nonce_url( admin_url( 'admin-post.php?action=wp2shell_scan_export' ), 'wp2shell_scan_export' );
	?>
	<div class="wrap">
		<h1 style="display:flex;align-items:center;gap:8px">
			<span class="dashicons dashicons-shield" style="color:#2271b1;font-size:26px;width:26px;height:26px"></span>
			<?php echo esc_html__( 'Compromise Scanner for wp2shell', 'compromise-scanner-for-wp2shell' ); ?>
			<span style="font-size:12px;color:#646970;font-weight:400">v<?php echo esc_html( WP2SHELL_SCAN_VERSION ); ?></span>
		</h1>
		<p style="max-width:64em;color:#3c434a">
			<?php echo esc_html__( 'A read-only check for known traces of the WordPress core wp2shell exploit chain (CVE-2026-63030 and CVE-2026-60137). It inspects the database and plugin directory and shows which checks matched. It does not modify the site and does not mitigate the vulnerability. Matched checks are not proof of a breach — see "What to do next" below.', 'compromise-scanner-for-wp2shell' ); ?>
		</p>

		<?php if ( isset( $_GET['scanned'] ) ) : // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only display flag after a nonce-verified redirect; no state is changed here. ?>
			<div class="notice notice-success is-dismissible"><p><?php echo esc_html__( 'Scan complete.', 'compromise-scanner-for-wp2shell' ); ?></p></div>
		<?php endif; ?>

		<div class="card" style="max-width:none;border-left:6px solid <?php echo esc_attr( $vmeta['color'] ); ?>;padding:16px 20px;margin-top:16px">
			<div style="display:flex;flex-wrap:wrap;align-items:center;gap:24px">
				<div>
					<div style="font-size:11px;text-transform:uppercase;letter-spacing:.5px;color:#646970"><?php echo esc_html__( 'Version status', 'compromise-scanner-for-wp2shell' ); ?></div>
					<div style="font-size:20px;font-weight:600;color:<?php echo esc_attr( $vm['color'] ); ?>"><?php echo esc_html( $vm['label'] ); ?> <span style="font-size:12px;font-weight:400;color:#646970"><?php echo esc_html( 'WP ' . $core_version ); ?></span></div>
				</div>
				<div>
					<div style="font-size:11px;text-transform:uppercase;letter-spacing:.5px;color:#646970"><?php echo esc_html__( 'Forensic verdict', 'compromise-scanner-for-wp2shell' ); ?></div>
					<div style="font-size:20px;font-weight:600;color:<?php echo esc_attr( $vmeta['color'] ); ?>"><?php echo esc_html( $vmeta['badge'] ); ?></div>
				</div>
				<div>
					<div style="font-size:11px;text-transform:uppercase;letter-spacing:.5px;color:#646970"><?php echo esc_html__( 'Forensic score', 'compromise-scanner-for-wp2shell' ); ?></div>
					<div style="font-size:20px;font-weight:600"><?php echo esc_html( (string) $score ); ?> <span style="font-size:12px;font-weight:400;color:#646970"><?php echo esc_html__( '(review at 25, compromised at 50)', 'compromise-scanner-for-wp2shell' ); ?></span></div>
				</div>
				<div>
					<div style="font-size:11px;text-transform:uppercase;letter-spacing:.5px;color:#646970"><?php echo esc_html__( 'Indicators matched', 'compromise-scanner-for-wp2shell' ); ?></div>
					<div style="font-size:20px;font-weight:600"><?php echo esc_html( $matched . ' / ' . count( $items ) ); ?></div>
				</div>
				<div>
					<div style="font-size:11px;text-transform:uppercase;letter-spacing:.5px;color:#646970"><?php echo esc_html__( 'Last scan', 'compromise-scanner-for-wp2shell' ); ?></div>
					<div style="font-size:14px;padding-top:4px"><?php echo $ran ? esc_html( wp_date( 'Y-m-d H:i', $ran ) ) : esc_html__( 'never', 'compromise-scanner-for-wp2shell' ); ?></div>
				</div>
				<div style="margin-left:auto;display:flex;gap:8px;align-items:center">
					<a href="<?php echo esc_url( $export_url ); ?>" class="button" title="<?php echo esc_attr__( 'Download the current result as a zip archive (JSON + plain text) to keep for your records or hand to whoever investigates.', 'compromise-scanner-for-wp2shell' ); ?>"><?php echo esc_html__( 'Export report (.zip)', 'compromise-scanner-for-wp2shell' ); ?></a>
					<a href="<?php echo esc_url( $rescan_url ); ?>" class="button button-primary"><?php echo esc_html__( 'Run scan', 'compromise-scanner-for-wp2shell' ); ?></a>
				</div>
			</div>
			<p style="margin:12px 0 0;color:#3c434a"><?php echo esc_html( $vmeta['note'] ); ?></p>
		</div>

		<?php if ( 'vulnerable' === $vstatus['status'] ) : ?>
			<div class="notice notice-error inline" style="margin:16px 0"><p>
				<?php echo esc_html( sprintf(
					/* translators: %s: WordPress core version. */
					__( 'This site runs WordPress %s, which is missing the wp2shell fix, so it is currently exploitable regardless of the forensic result below. Update core to 6.8.6 / 6.9.5 / 7.0.2 (or later); this scanner does not mitigate.', 'compromise-scanner-for-wp2shell' ),
					$core_version
				) ); ?>
			</p></div>
		<?php elseif ( 'patched' === $vstatus['status'] ) : ?>
			<div class="notice notice-success inline" style="margin:16px 0"><p>
				<?php echo esc_html( sprintf(
					/* translators: %s: WordPress core version. */
					__( 'This site runs WordPress %s, which contains the wp2shell fix. Version status is separate from the forensic result below: being patched now does not rule out an exploit that occurred before the update.', 'compromise-scanner-for-wp2shell' ),
					$core_version
				) ); ?>
			</p></div>
		<?php else : ?>
			<div class="notice notice-warning inline" style="margin:16px 0"><p>
				<?php echo esc_html( sprintf(
					/* translators: %s: WordPress core version. */
					__( 'Could not classify WordPress %s against the affected range. If this is an old or custom build, update to a current release to be safe.', 'compromise-scanner-for-wp2shell' ),
					$core_version
				) ); ?>
			</p></div>
		<?php endif; ?>

		<h2 style="margin-top:24px"><?php echo esc_html__( 'Findings', 'compromise-scanner-for-wp2shell' ); ?></h2>
		<table class="widefat striped">
			<thead>
				<tr>
					<th style="width:90px"><?php echo esc_html__( 'Severity', 'compromise-scanner-for-wp2shell' ); ?></th>
					<th><?php echo esc_html__( 'Indicator', 'compromise-scanner-for-wp2shell' ); ?></th>
					<th style="width:120px"><?php echo esc_html__( 'Result', 'compromise-scanner-for-wp2shell' ); ?></th>
					<th style="width:34%"><?php echo esc_html__( 'Detail', 'compromise-scanner-for-wp2shell' ); ?></th>
				</tr>
			</thead>
			<tbody>
			<?php foreach ( $items as $item ) : ?>
				<?php $smeta = wp2shell_scan_severity_meta( $item['severity'] ); ?>
				<tr>
					<td>
						<span style="display:inline-block;padding:2px 8px;border-radius:3px;font-size:11px;font-weight:600;color:#fff;background:<?php echo esc_attr( $smeta['color'] ); ?>">
							<?php echo esc_html( $smeta['label'] ); ?>
						</span>
					</td>
					<td><?php echo esc_html( $item['label'] ); ?></td>
					<td>
						<?php if ( $item['hit'] ) : ?>
							<span style="color:#b32d2e;font-weight:600"><?php echo esc_html__( 'Matched', 'compromise-scanner-for-wp2shell' ); ?></span>
						<?php else : ?>
							<span style="color:#1a7f37"><?php echo esc_html__( 'Not matched', 'compromise-scanner-for-wp2shell' ); ?></span>
						<?php endif; ?>
					</td>
					<td style="color:#50575e"><?php echo '' !== $item['detail'] ? esc_html( $item['detail'] ) : '&mdash;'; ?></td>
				</tr>
			<?php endforeach; ?>
			</tbody>
		</table>

		<h2 style="margin-top:24px"><?php echo esc_html__( 'What to do next', 'compromise-scanner-for-wp2shell' ); ?></h2>
		<?php if ( 'clean' === $verdict ) : ?>
			<ul style="list-style:disc;margin-left:20px;max-width:64em;color:#3c434a">
				<li><?php echo esc_html__( 'No checks matched. Keep WordPress core updated and re-run this scan occasionally.', 'compromise-scanner-for-wp2shell' ); ?></li>
				<li><?php echo esc_html__( 'If the version status above is "Vulnerable", update core to a fixed version (6.8.6 / 6.9.5 / 7.0.2 or later).', 'compromise-scanner-for-wp2shell' ); ?></li>
			</ul>
		<?php else : ?>
			<p style="max-width:64em;color:#3c434a"><?php echo esc_html__( 'Some checks matched. Please read this before doing anything — the steps are in order of least to most disruptive:', 'compromise-scanner-for-wp2shell' ); ?></p>
			<ol style="margin-left:20px;max-width:64em;color:#3c434a;line-height:1.7">
				<li><?php echo esc_html__( 'Do not act on this quick check alone. It looks for known traces of one specific exploit and can report matches that turn out to be harmless.', 'compromise-scanner-for-wp2shell' ); ?></li>
				<li><?php echo esc_html__( 'Go through the matched checks above and ask your webmaster or hosting provider whether each has a known, legitimate explanation (for example a recent embed, a newly added administrator, or a deleted account).', 'compromise-scanner-for-wp2shell' ); ?></li>
				<li><?php echo esc_html__( 'If something cannot be explained, consider a proper investigation: review server and access logs, check file integrity, and involve a security professional.', 'compromise-scanner-for-wp2shell' ); ?></li>
				<li><?php echo esc_html__( 'Restoring from a known-good backup or reinstalling WordPress is a last resort. Consider it only after the steps above — never on the basis of this quick check alone.', 'compromise-scanner-for-wp2shell' ); ?></li>
				<li><?php echo esc_html__( 'Separately, if the version status above is "Vulnerable", update core to a fixed version (6.8.6 / 6.9.5 / 7.0.2 or later).', 'compromise-scanner-for-wp2shell' ); ?></li>
			</ol>
		<?php endif; ?>

		<h2 style="margin-top:24px"><?php echo esc_html__( 'About this scan', 'compromise-scanner-for-wp2shell' ); ?></h2>
		<p style="max-width:64em;font-size:13px;color:#646970">
			<?php echo esc_html__( 'This is a quick, read-only check. It reports which of a fixed list of checks matched — nothing more. Matched checks are not proof of a breach: each can have an ordinary cause, so verify them individually. An all-clear result is not a guarantee either, because a careful attacker can remove traces and other attacks leave different evidence. It does not replace keeping core updated or a proper investigation.', 'compromise-scanner-for-wp2shell' ); ?>
		</p>
		<p style="max-width:64em;font-size:12px;color:#8c8f94">
			<?php echo esc_html__( 'Provided "as is", without warranty of any kind. To the maximum extent permitted by law, the authors and distributors accept no liability for any damage, false positives, missed detections, or actions taken based on its output. You are responsible for verifying its results and for your authorization to run it.', 'compromise-scanner-for-wp2shell' ); ?>
		</p>

		<hr style="margin:24px 0">
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"
			onsubmit="return confirm('<?php echo esc_js( __( 'Remove the Compromise Scanner for wp2shell plugin now?', 'compromise-scanner-for-wp2shell' ) ); ?>');">
			<input type="hidden" name="action" value="wp2shell_scan_selfdestruct">
			<?php wp_nonce_field( 'wp2shell_scan_selfdestruct' ); ?>
			<button type="submit" class="button button-secondary"><?php echo esc_html__( 'Remove this plugin', 'compromise-scanner-for-wp2shell' ); ?></button>
			<span style="font-size:12px;color:#8c8f94;margin-left:8px"><?php echo esc_html__( 'Deactivates and deletes the plugin files.', 'compromise-scanner-for-wp2shell' ); ?></span>
		</form>
	</div>
	<?php
}

/**
 * Confirmation notice after the plugin removes itself (shown once, on redirect).
 */
add_action( 'admin_notices', function () {
	if ( ! current_user_can( 'manage_options' ) || ! isset( $_GET['wp2shell_scan_removed'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only display flag after a nonce-verified redirect; no state is changed here.
		return;
	}
	$ok = '1' === sanitize_text_field( wp_unslash( $_GET['wp2shell_scan_removed'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- See above.
	if ( $ok ) {
		echo '<div class="notice notice-success is-dismissible"><p>' . esc_html__( 'Compromise Scanner for wp2shell removed itself successfully.', 'compromise-scanner-for-wp2shell' ) . '</p></div>';
	} else {
		echo '<div class="notice notice-error is-dismissible"><p>' . esc_html__( 'Compromise Scanner for wp2shell could not delete its files. Remove wp-content/plugins/compromise-scanner-for-wp2shell/ manually.', 'compromise-scanner-for-wp2shell' ) . '</p></div>';
	}
} );
