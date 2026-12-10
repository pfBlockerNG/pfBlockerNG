<?php

/**
 * The GeoIP page generator the package ran before the Core Updater converted MaxMind (issue #4453 moved it out of the
 * package): it reads the continent files of $pfb['ccdir'] and writes the country files and the pages. The tests keep it
 * as the oracle the geo-catalog renderer (pfb_geoip_render_catalog()) is compared against, byte for byte.
 */

// Function to process Continent txt files and create Country ISO files and to Generate GUI PHP files.
function pfblockerng_get_countries($output_root = '/usr/local/www/pfblockerng') {
	global $g, $pfb;
	if (!is_dir($output_root) && !@mkdir($output_root, 0755, TRUE)) {
		return FALSE;
	}
	$output_ok = TRUE;

	$coptions4 = $coptions6 = array();
	$options4 = $options6 = '';

	$geoip_files = array (	'Africa'		=> "{$pfb['ccdir']}/Africa_v4.txt",
				'Antarctica'		=> "{$pfb['ccdir']}/Antarctica_v4.txt",
				'Asia'			=> "{$pfb['ccdir']}/Asia_v4.txt",
				'Europe'		=> "{$pfb['ccdir']}/Europe_v4.txt",
				'North America'		=> "{$pfb['ccdir']}/North_America_v4.txt",
				'Oceania'		=> "{$pfb['ccdir']}/Oceania_v4.txt",
				'South America'		=> "{$pfb['ccdir']}/South_America_v4.txt",
				'Proxy and Satellite'	=> "{$pfb['ccdir']}/Proxy_and_Satellite_v4.txt",
				'Top Spammers'		=> "{$pfb['ccdir']}/Top_Spammers_v4.info"
				);

	// Collect data to generate new continent PHP files.
	$log = " Creating pfBlockerNG Continent PHP files\n";
	pfb_logger("{$log}", 4);

	$roptions4 = array();

	foreach ($geoip_files as $cont => $file) {
		$continent = $continent_en = '';

		// issue #1507: $ftotal4/$ftotal6 are assigned only when a continent has
		// data -- reset per continent so a data-less one renders 0, not the
		// previous continent's count.
		$ftotal4 = $ftotal6 = 0;

		// Process the following for IPv4 and IPv6
		foreach (array('4', '6') as $type) {

			$cont_length = strlen($cont);
			if ($cont_length < 8) {
				$tab = "\t\t\t";
			} elseif ($cont_length < 19) {
				$tab = "\t\t";
			} else {
				$tab = "\t";
			}

			$log = " IPv{$type} {$cont}{$tab}\n";
			pfb_logger("{$log}", 4);

			if ($type == '6') {
				$file = str_replace('v4', 'v6', $file);
			}

			// issue #1261: NULL (read failure) -> 0, matching the exec()-era `?: 0`
			// fallback (a legitimately-empty file also yields 0).
			$lastline		= pfb_count_lines($file) ?? 0;
			$pfb['complete']	= FALSE;
			$linenum		= 1;
			$total			= 0;
			// $country/$isocode are carried across lines and read in the
			// `$pfb['complete']` flush block below; default them so they are
			// always defined (the flush only runs after a header has set them).
			$country		= '';
			$isocode		= '';

			if (($handle = @fopen("{$file}", 'r')) !== FALSE) {
				while (($line = @fgets($handle)) !== FALSE) {

					$line = trim($line);
					if (str_starts_with($line, '#')) {
						if ($pfb['complete']) {
							if (file_exists("{$pfb['ccdir']}/{$isocode}_v{$type}.txt")) {

								${'coptions' . $type}[] = "{$country}|\"{$isocode}\" => \"{$country} {$isocode} ({$total})\"";

								// Only collect IPv4 for Reputation Tab
								if ($type == '4' && strpos($isocode, '_rep') === FALSE) {
									$roptions4[] = "{$country}|\"{$isocode}\" => \"{$country} {$isocode} ({$total})\"";
								}
							}

							// Clear variables and restart Continent collection process
							$total = 0;
							$pfb['complete'] = FALSE;
						}

						if (strpos($line, 'Continent IPv') !== FALSE) {
							$continent = trim(str_replace(':', '', strstr($line, ':', FALSE)));
						}
						if (strpos($line, 'Continent en:') !== FALSE) {
							$continent_en = trim(str_replace(':', '', strstr($line, ':', FALSE)));
						}
						if (strpos($line, 'Country: ') !== FALSE) {
							$country = str_replace('# Country: ', '', $line);
						}
						if (strpos($line, 'ISO Code: ') !== FALSE) {
							$isocode = str_replace('# ISO Code: ', '', $line);

							// Remove previous ISO file
							if ($cont != 'Top Spammers') {
								unlink_if_exists("{$pfb['ccdir']}/{$isocode}_v{$type}.txt");
							}
						}

						// Create placeholder for null ISO Data or 'undefined ISO Represented'
						if (strpos($line, 'Total Networks: 0') !== FALSE || strpos($line, 'Total Networks: NA') !== FALSE) {
							if (!empty(pfb_filter($isocode, PFB_FILTER_WORD, 'php'))) {
									$output_ok = @file_put_contents("{$pfb['ccdir']}/{$isocode}_v{$type}.txt", '', LOCK_EX) !== FALSE
										&& $output_ok;
							}
							$pfb['complete'] = TRUE;
						}
					}

					elseif (!str_starts_with($line, '#')) {
						if (!empty(pfb_filter($isocode, PFB_FILTER_WORD, 'php'))) {
							if ($cont == 'Top Spammers') {
								// issue #1261: display-only total -- NULL (read failure) -> 0.
								$total = pfb_count_lines("{$pfb['ccdir']}/{$isocode}_v{$type}.txt") ?? 0;
							} else {
								$total++;
								if (!empty($line)) {
									$output_ok = @file_put_contents(
										"{$pfb['ccdir']}/{$isocode}_v{$type}.txt", "{$line}\n", FILE_APPEND | LOCK_EX
									) !== FALSE && $output_ok;
								}
							}
						}
						$pfb['complete'] = TRUE;
					}

					// Save last EOF ISO IP data
					if ($linenum == $lastline) {
						if (!empty(pfb_filter($isocode, PFB_FILTER_WORD, 'php'))) {
							// Create placeholder for null ISO Data or 'undefined ISO Represented'
							if (strpos($line, 'Total Networks: 0') !== FALSE || strpos($line, 'Total Networks: NA') !== FALSE) {
								$output_ok = @file_put_contents("{$pfb['ccdir']}/{$isocode}_v{$type}.txt", '', LOCK_EX) !== FALSE
									&& $output_ok;
							}

							if (file_exists("{$pfb['ccdir']}/{$isocode}_v{$type}.txt")) {
								${'coptions' . $type}[] = "{$country}|\"{$isocode}\" => \"{$country} {$isocode} ({$total})\"";

								if ($type == '4' && strpos($isocode, '_rep') === FALSE) {
									$roptions4[] = "{$country}|\"{$isocode}\" => \"{$country} {$isocode} ({$total})\"";
								}
							}
						}
					}
					$linenum++;
				}
			}

			if ($handle) {
				@fclose($handle);
			}

			if (empty($continent)) {
				pfb_logger("Continent data [ {$cont} ] not found\n", 4);
				continue;
			}

			// Sort IP Countries alphabetically and build PHP drop-down lists for Continent tabs
			if (!empty(${'coptions' . $type})) {
				if ($cont != 'Top Spammers') {
					sort(${'coptions' . $type}, SORT_STRING);
				}
				${'ftotal' . $type} = count(${'coptions' . $type});
				// Remove prefixed Country string (Used to sort array)
				${'options' . $type} = pfb_geoip_options_literal(array_map(
					static fn (string $option): string => ltrim(strstr($option, '|', FALSE), '|'), ${'coptions' . $type}));
			}
			unset(${'coptions' . $type});
		}

		// #1493 defect 2: the heredoc below reads $options4/$options6 once per
		// continent, but the per-continent tail unconditionally unsets them
		// below -- a continent whose coptions4/6 stayed empty (fopen failure,
		// or genuinely no data) never re-enters the guarded block above to
		// reassign them, so anything after the first continent needs this fill.
		$options4 ??= ''; // @phpstan-ignore nullCoalesce.variable (dynamic ${'options4'} unset at the previous continent's tail is invisible to PHPStan)
		$options6 ??= ''; // @phpstan-ignore nullCoalesce.variable (dynamic ${'options6'} unset at the previous continent's tail is invisible to PHPStan)

		$php_data = pfb_geoip_continent_page($continent, $continent_en, $options4, $options6, $ftotal4, $ftotal6);

		// Update each Continent PHP file.
		if (!empty(pfb_filter($continent_en, PFB_FILTER_WORD, 'php'))) {
			$output_ok = @file_put_contents(
				"{$output_root}/pfblockerng_{$continent_en}.php", $php_data, LOCK_EX
			) !== FALSE && $output_ok;
		}

		// Unset Arrays
		unset(${'options4'}, ${'options6'}, $php_data);

	}	// End foreach 'Six Continents and Proxy/Satellite' update PHP script builder process

	// Sort Countries IPv4 alphabetically and build XML <option> data for Reputation tab (IPv6 not used by ET IQRisk)

	sort($roptions4, SORT_STRING);
	// Remove prefixed Country string (Used to sort array)
	$et_options = pfb_geoip_options_literal(array_map(
		static fn (string $option): string => ltrim(strstr($option, '|', FALSE), '|'), $roptions4));

	//Build Reputation Tab
	$output_ok = pfb_build_reputation_tab($et_options, $output_root) && $output_ok;

	$log = "Country Code Update Ended\n\n";
	pfb_logger("{$log}", 4);

	// Unset arrays
	unset($roptions4, $et_options);
	return $output_ok;
}
