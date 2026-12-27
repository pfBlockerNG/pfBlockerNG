<?php
/*
 * pfblockerng_list_script_edit.inc
 *
 * part of pfSense (https://www.pfsense.org)
 * Copyright (c) 2015-2026 Rubicon Communications, LLC (Netgate)
 * Copyright (c) 2015-2024 BBcan177@gmail.com
 * All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// issue #4365: the Edit List Scripts page's script operations, included by pfblockerng_edit_list_scripts.php ONLY, as
// pfblockerng_hook_edit.inc is by Edit Hooks (containment: tests/php/HookEditFileContainmentTest.php). A list script
// runs in every Update, so authoring one is the same root-equivalent trust class as a hook: the page and the delete
// both require isAllowedPage('diag_command.php'). Issue #4454: Core keeps the scripts; every operation is a Core call
// ($call, pfb_core_call() on the box), and the built-ins Core ships are shown here but never changed (issue #6132).

/** The list-script groups the editor offers: the file-name prefix and its label. */
function pfb_list_script_groups(): array
{
	return ['ip_pre' => gettext('IP Pre'), 'ip_post' => gettext('IP Post'), 'dnsbl_pre' => gettext('DNSBL Pre'),
		'dnsbl_post' => gettext('DNSBL Post')];
}

/** The admin's scripts of $group, or with $shipped those pfBlockerNG ships, among $scripts (pfb_list_scripts_core(): name => built-in), name => name. */
function pfb_list_scripts(string $group, array $scripts, bool $shipped = FALSE): array
{
	$out = [];
	foreach ($scripts as $name => $builtin) {
		if ($builtin === $shipped && array_key_exists($group, pfb_list_script_groups()) && str_starts_with((string) $name, "{$group}_")) {
			$out[(string) $name] = (string) $name;
		}
	}
	return $out;
}

/** TRUE when $script is a bare name pfb_list_scripts($group, $scripts) lists: one the page may change. */
function pfb_list_script_valid(string $script, string $group, array $scripts): bool
{
	return $script !== '' && array_key_exists($script, pfb_list_scripts($group, $scripts));
}

/** TRUE when pfBlockerNG ships $script: Core says so ($scripts), or, when it lists none, the name is one it reserves (issue #5137). */
function pfb_list_script_shipped(string $script, array $scripts): bool
{
	return $scripts[$script] ?? preg_match('/\A(ip|dnsbl)_(pre|post)_pfB_/i', $script) === 1;
}

/** The new script name <group>_<core>.<lang>, or NULL for a group, core ([A-Za-z0-9_]{1,200}) or language outside the set. */
function pfb_list_script_compose_filename(string $group, string $core, string $lang): ?string
{
	if (!array_key_exists($group, pfb_list_script_groups()) || !array_key_exists($lang, pfb_edit_hooks_languages()) ||
	    preg_match('/\A[A-Za-z0-9_]{1,200}\z/', $core) !== 1) {
		return NULL;
	}
	return "{$group}_{$core}.{$lang}";
}

/** Template for a new list script of $group in $lang (star, sh or py). */
function pfb_list_script_template(string $group, string $lang): string
{
	$kind = str_starts_with($group, 'dnsbl') ? 'DNSBL' : 'IP';
	$stage = str_ends_with($group, '_post') ? 'post' : 'pre';
	if ($lang === 'star') {
		return "# pfBlockerNG {$kind} list {$stage}-script. pfBlockerNG Core calls transform(text, family) with the\n" .
			"# feed's text and its family (\"_v4\", \"_v6\" or \"dnsbl\") and keeps the list of rows it returns.\n" .
			"# Builtins: json, load() of other .star files in this folder, and csv.read_row(line), which\n" .
			"# returns the list of fields of one line of CSV: [] for an empty line, and maybe fewer than the\n" .
			"# others for a damaged one.\n" .
			"# A list script has no file, network or process access.\n" .
			"\n" .
			"def transform(text, family):\n" .
			"    return [line for line in text.splitlines() if line and not line.startswith(\"#\")]\n";
	}
	$contract = "# DEPRECATED: shell and Python list scripts are deprecated.\n" .
		"# Starlark (.star) is the preferred list-script language.\n" .
		"#\n" .
		"# pfBlockerNG {$kind} list {$stage}-script: the first argument is the feed file, which the script\n" .
		"# rewrites in place; the second is the family (_v4, _v6 or dnsbl). A non-zero exit fails it.\n";
	if ($lang === 'py') {
		return "#!/path/to/python3\n" . $contract .
			"# Replace the first line with the path of a Python 3 interpreter installed on this box;\n" .
			"# pfBlockerNG provides none for list scripts.\n" .
			"\n" .
			"import sys\n" .
			"\n" .
			"with open(sys.argv[1]) as f:\n" .
			"    rows = [line for line in f if line.strip() and not line.startswith('#')]\n" .
			"with open(sys.argv[1], 'w') as f:\n" .
			"    f.writelines(rows)\n";
	}
	return "#!/bin/sh\n" . $contract .
		"\n" .
		"sed -e '/^#/d' -e '/^\$/d' \"\$1\" > \"\$1.tmp\" && mv \"\$1.tmp\" \"\$1\"\n";
}

/** The Edit List Scripts state before a request. */
function pfb_edit_list_scripts_default_state(?string $redirect = NULL): array
{
	return [
		'errors' => [], 'sel_group' => '', 'sel_script' => '', 'content' => '',
		'new_core' => '', 'new_lang' => 'star', 'new_group' => '', 'notice' => NULL,
		'redirect' => $redirect, 'scripts' => [],
	];
}

/** Check access before invoking the request callbacks or touching request data. */
function pfb_edit_list_scripts_controller(bool $allowed, callable $post, callable $get, ?callable $call = NULL): array
{
	$redirect = pfb_edit_hooks_access($allowed);
	if ($redirect !== NULL) {
		return pfb_edit_list_scripts_default_state($redirect);
	}
	return pfb_edit_list_scripts_request((array) $post(), (array) $get(), $call);
}

/** The Edit List Scripts request: load (GET), create, save or delete (POST); returns state plus a PRG redirect when done. */
function pfb_edit_list_scripts_request(array $post, array $get, ?callable $call = NULL): array
{
	$call ??= 'pfb_core_call';
	$page = '/pfblockerng/pfblockerng_edit_list_scripts.php?';
	$state = pfb_edit_list_scripts_default_state();
	$scripts = pfb_list_scripts_core($call);
	if ($scripts === NULL) {
		$state['errors'][] = gettext('The list scripts could not be loaded: the pfBlockerNG service did not answer. Check pfb_core in Status > Services, then reload the page.');
		$scripts = [];
	}
	$state['scripts'] = $scripts;
	if (!$post) {
		if (isset($get['saved'])) {
			$state['notice'] = gettext('List script saved.');
		} elseif (!empty($get['deleted'])) {
			$state['notice'] = gettext('List script deleted.');
		}
		if (isset($get['group'], $get['script'])) {
			$group = (string) $get['group'];
			$script = (string) $get['script'];
			$known = pfb_list_script_valid($script, $group, $scripts) || isset(pfb_list_scripts($group, $scripts, TRUE)[$script]);
			$answer = $known ? $call('ReadListScript', ['name' => $script], NULL, PFB_CORE_PAGE_TIMEOUT) : NULL;
			if ($answer === NULL) {
				$state['errors'][] = gettext('That script is not a list script of the selected group.');
			} elseif (($failure = pfb_update_core_failure($answer)) !== NULL) {
				$state['errors'][] = sprintf(gettext('The list script could not be read: %s'), $failure);
			} else {
				$state['sel_group'] = $group;
				$state['sel_script'] = $script;
				$state['content'] = (string) ($answer['body']['content'] ?? '');
			}
		}
		return $state;
	}

	$state['sel_group'] = (string) ($post['pfb_els_cur_group'] ?? '');
	$state['sel_script'] = (string) ($post['pfb_els_cur_script'] ?? '');
	$post_raw = (string) ($post['pfb_els_content'] ?? '');
	$nul_error = pfb_script_nul_error($post_raw);
	$state['content'] = pfb_sanitize_text_area($post_raw);
	if (isset($post['pfb_els_create'])) {
		$group = (string) ($post['pfb_els_new_group'] ?? '');
		$core = (string) ($post['pfb_els_new_core'] ?? '');
		$lang = (string) ($post['pfb_els_new_lang'] ?? '');
		$name = pfb_list_script_compose_filename($group, $core, $lang);
		if ($name === NULL) {
			$state['errors'][] = gettext('Invalid new-script fields: Name must be letters, digits, and underscores only, and Language must be Starlark, Shell or Python.');
		} elseif ($scripts[$name] ?? FALSE) {
			$state['errors'][] = gettext('A list script pfBlockerNG ships has that name. Choose a different Name.');
		} elseif (array_key_exists($name, $scripts)) {
			$state['errors'][] = gettext('A list script with that name already exists. Choose a different Name.');
		} elseif (($failure = pfb_update_core_failure($answer = pfb_list_script_save($call, $name, pfb_list_script_template($group, $lang), TRUE))) !== NULL) {
			$state['errors'][] = ($answer['body']['error']['code'] ?? NULL) === 'conflict'
				? gettext('A list script with that name already exists. Choose a different Name.')
				: sprintf(gettext('The list script could not be created: %s'), $failure);
		} else {
			$state['redirect'] = $page . http_build_query(['group' => $group, 'script' => $name]);
			return $state;
		}
		$state['new_group'] = $group;
		$state['new_core'] = $core;
		$state['new_lang'] = pfb_hook_editor_lang_for('', $lang);
	} elseif (($post['pfb_els_delete'] ?? '') !== '') {
		$script = (string) ($post['pfb_els_del_script'] ?? '');
		if (pfb_list_script_delete($script, (string) ($post['pfb_els_del_group'] ?? ''), $call, $scripts)) {
			$state['redirect'] = $page . http_build_query(['deleted' => $script]);
			return $state;
		}
		$state['errors'][] = gettext('That list script could not be deleted. Reload the page and try again.');
	} elseif (isset($post['pfb_els_save']) && $nul_error === NULL) {
		if (!pfb_list_script_valid($state['sel_script'], $state['sel_group'], $scripts)) {
			$state['errors'][] = gettext('Select a valid, existing list script before saving (load it from the picker above first).');
		} elseif (($failure = pfb_update_core_failure(pfb_list_script_save($call, $state['sel_script'], $state['content'], FALSE))) !== NULL) {
			$state['errors'][] = sprintf(gettext('The list script could not be saved: %s'), $failure);
		} else {
			$state['redirect'] = $page . http_build_query(['group' => $state['sel_group'], 'script' => $state['sel_script'], 'saved' => '1']);
			return $state;
		}
	}
	// A script is code: a Save holding a NUL is refused here (dropping the line would change what it does), and a failed
	// Create or Delete shows why the editor's buffer lost lines.
	if ($nul_error !== NULL) {
		$state['errors'][] = $nul_error;
	}
	return $state;
}

/**
 * Removes the admin's list script $script of $group from Core: only one pfb_list_scripts() lists ($scripts: Core's list, asked
 * when NULL), and only for a full administrator.
 */
function pfb_list_script_delete(string $script, string $group, ?callable $call = NULL, ?array $scripts = NULL): bool
{
	if (function_exists('isAllowedPage') && !isAllowedPage('diag_command.php')) {
		return FALSE;
	}
	$call ??= 'pfb_core_call';
	if (!pfb_list_script_valid($script, $group, $scripts ?? pfb_list_scripts_core($call) ?? [])) {
		return FALSE;
	}
	$failure = pfb_update_core_failure($call('DeleteListScript', ['requestId' => bin2hex(random_bytes(16)), 'name' => $script], NULL,
		PFB_CORE_PAGE_TIMEOUT));
	$logged = str_replace(["\r", "\n"], ' ', $script);
	pfb_logger($failure === NULL ? "[ pfB List Script ] deleted '{$logged}'\n" : "[ pfB List Script ] failed to delete '{$logged}': {$failure}\n",
		$failure === NULL ? 1 : 2);
	return $failure === NULL;
}
