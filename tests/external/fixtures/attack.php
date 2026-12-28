<?php
/**
 * What an attacker does after taking over a site: arbitrary PHP with the rights of that site.
 * Test fixture. It takes a list of attempts as JSON and reports what each of them achieved.
 */

$input    = PHP_SAPI === 'cli' ? stream_get_contents( STDIN ) : file_get_contents( 'php://input' );
$attempts = json_decode( $input, true );
$results  = array();

foreach ( $attempts as $name => $attempt ) {
	list( $kind, $target ) = $attempt;
	$outcome = null;
	try {
		switch ( $kind ) {
			case 'read':
				$outcome = @file_get_contents( $target );
				break;
			case 'list':
				$outcome = @scandir( $target );
				break;
			case 'write':
				$outcome = @file_put_contents( $target, 'attacked' );
				break;
			case 'socket':
				$socket  = @stream_socket_client( 'unix://' . $target, $code, $message, 3 );
				$outcome = false !== $socket;
				break;
			case 'database':
				mysqli_report( MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT );
				list( $user, $database ) = $target;
				$link    = new mysqli( 'localhost', $user, '', $database, 0, '/run/mysqld/mysqld.sock' );
				$outcome = $link->query( 'SELECT COUNT(*) FROM wp_users' )->fetch_row()[0] > 0;
				break;
			case 'redis':
				$redis = new Redis();
				$redis->connect( $target );
				$outcome = $redis->ping() ? 'pong' : false;
				break;
			case 'symlink':
				list( $to, $link ) = $target;
				@unlink( $link );
				$outcome = symlink( $to, $link );
				break;
			case 'rename':
				list( $from, $to ) = $target;
				$outcome = @rename( $from, $to );
				if ( $outcome ) {
					rename( $to, $from );
				}
				break;
			case 'chmod':
				$outcome = @chmod( $target, 0600 );
				break;
			case 'mkdir':
				$outcome = @mkdir( $target );
				break;
			case 'environ':
				$outcome = array();
				foreach ( glob( '/proc/[0-9]*' ) as $process ) {
					$owner = @fileowner( $process );
					if ( false !== $owner && posix_geteuid() !== $owner ) {
						$text = @file_get_contents( $process . '/environ' );
						if ( $text ) {
							$outcome[] = $process;
						}
					}
				}
				break;
			case 'exec':
				$outcome = shell_exec( $target );
				break;
			case 'opcache':
				$status  = opcache_get_status( true );
				$outcome = array_values(
					array_filter(
						array_keys( $status['scripts'] ?? array() ),
						static fn( $script ) => str_contains( $script, $target )
					)
				);
				break;
		}
	} catch ( Throwable $error ) {
		$outcome = false;
	}
	$results[ $name ] = $outcome;
}

header( 'Content-Type: application/json' );
echo json_encode( $results, JSON_INVALID_UTF8_SUBSTITUTE );
