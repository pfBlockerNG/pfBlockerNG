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

// issue #4365: the Edit List Scripts page's file operations, included by pfblockerng_edit_list_scripts.php ONLY, as
// pfblockerng_hook_edit.inc is by Edit Hooks (containment: tests/php/HookEditFileContainmentTest.php). A list script
// runs in every Update, so authoring one is the same root-equivalent trust class as a hook: the page and the delete
// both require isAllowedPage('diag_command.php').

/** The list-script groups the editor offers: the file-name prefix and its label. */
function pfb_list_script_groups(): array
{
	return ['ip_pre' => gettext('IP Pre'), 'ip_post' => gettext('IP Post'), 'dnsbl_pre' => gettext('DNSBL Pre'),
		'dnsbl_post' => gettext('DNSBL Post')];
}

/** The folder the editor writes: the first list-script folder Core searches. */
function pfb_list_script_dir(): string
{
	return PFB_LIST_SCRIPT_DIRS[0];
}

/**
 * The scripts of $group (pfb_list_script_groups()) in $dir: <group>_*.{star,sh,py} regular files whose real path sits
 * directly in $dir, keyed and valued by basename, as pfb_hook_scripts() lists hooks.
 */
function pfb_list_scripts(string $group, ?string $dir = null): array
{
	$dir ??= pfb_list_script_dir();
	$real_dir = realpath($dir);
	if (!array_key_exists($group, pfb_list_script_groups()) || $real_dir === FALSE) {
		return [];
	}
	$out = [];
	foreach (glob("{$dir}/{$group}_*.{star,sh,py}", GLOB_BRACE) ?: [] as $path) {
		$real = realpath($path);
		if ($real !== FALSE && dirname($real) === $real_dir && is_file($real)) {
			$out[basename($path)] = basename($path);
		}
	}
	ksort($out);
	return $out;
}

/** TRUE when $script is a bare name pfb_list_scripts($group, $dir) lists. */
function pfb_list_script_valid(string $script, string $group, ?string $dir = null): bool
{
	return $script !== '' && basename($script) === $script && array_key_exists($script, pfb_list_scripts($group, $dir));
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

/** A list script's mode: a Starlark script is read by Core, a shell or Python one executed. */
function pfb_list_script_mode(string $script): int
{
	return str_ends_with($script, '.star') ? 0644 : 0755;
}

/** Template for a new list script of $group in $lang (star, sh or py). */
function pfb_list_script_template(string $group, string $lang): string
{
	$kind = str_starts_with($group, 'dnsbl') ? 'DNSBL' : 'IP';
	$stage = str_ends_with($group, '_post') ? 'post' : 'pre';
	if ($lang === 'star') {
		return "# pfBlockerNG {$kind} list {$stage}-script. pfBlockerNG Core calls transform(text, family) with the\n" .
			"# feed's text and its family (\"_v4\", \"_v6\" or \"dnsbl\") and keeps the list of rows it returns.\n" .
			"# Builtins: json, cidr_aggregate(rows), and load() of other .star files in this folder.\n" .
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
		"grep -v -e '^#' -e '^\$' \"\$1\" > \"\$1.tmp\" && mv \"\$1.tmp\" \"\$1\"\n";
}

/** The Edit List Scripts state before a request. */
function pfb_edit_list_scripts_default_state(?string $redirect = NULL): array
{
	return [
		'errors' => [], 'sel_group' => '', 'sel_script' => '', 'content' => '',
		'new_core' => '', 'new_lang' => 'star', 'new_group' => '', 'notice' => NULL,
		'redirect' => $redirect,
	];
}

/** Check access before invoking the request callbacks or touching request data. */
function pfb_edit_list_scripts_controller(bool $allowed, callable $post, callable $get, ?string $dir = null): array
{
	$redirect = pfb_edit_hooks_access($allowed);
	if ($redirect !== NULL) {
		return pfb_edit_list_scripts_default_state($redirect);
	}
	return pfb_edit_list_scripts_request((array) $post(), (array) $get(), $dir);
}

/** Writes $content to $path through a temporary file renamed over it, with the script's mode. */
function pfb_list_script_write(string $path, string $content): bool
{
	$tmp = @tempnam(dirname($path), '.pfbels_');
	$ok = $tmp !== FALSE && @file_put_contents($tmp, $content) === strlen($content) &&
		@chmod($tmp, pfb_list_script_mode($path)) && @rename($tmp, $path);
	if (!$ok && $tmp !== FALSE) {
		@unlink($tmp);
	}
	return $ok;
}

/** Writes $template to the new script $path opened as $handle; a script it cannot finish is removed. */
function pfb_list_script_create($handle, string $path, string $template): bool
{
	$ok = @fwrite($handle, $template) === strlen($template);
	@fclose($handle);
	if (!$ok || !@chmod($path, pfb_list_script_mode($path))) {
		@unlink($path);
		return FALSE;
	}
	return TRUE;
}

/** The Edit List Scripts request: load (GET), create, save or delete (POST); returns state plus a PRG redirect when done. */
function pfb_edit_list_scripts_request(array $post, array $get, ?string $dir = null): array
{
	$page = '/pfblockerng/pfblockerng_edit_list_scripts.php?';
	$state = pfb_edit_list_scripts_default_state();
	if (!$post) {
		if (isset($get['saved'])) {
			$state['notice'] = gettext('List script saved.');
		} elseif (!empty($get['deleted'])) {
			$state['notice'] = gettext('List script deleted.');
		}
		if (isset($get['group'], $get['script'])) {
			$group = (string) $get['group'];
			$script = (string) $get['script'];
			$path = pfb_list_script_valid($script, $group, $dir) ? pfb_hook_editor_path($script, $dir ?? pfb_list_script_dir()) : NULL;
			$body = ($path !== NULL) ? @file_get_contents($path) : FALSE;
			if ($body === FALSE) {
				$state['errors'][] = gettext('That script is not a list script of the selected group.');
			} elseif (!mb_check_encoding($body, 'UTF-8')) {
				$state['errors'][] = gettext('The selected list script is not valid UTF-8 -- fix it on disk before editing it here.');
			} else {
				$state['sel_group'] = $group;
				$state['sel_script'] = $script;
				$state['content'] = $body;
			}
		}
		return $state;
	}

	$state['sel_group'] = (string) ($post['pfb_els_cur_group'] ?? '');
	$state['sel_script'] = (string) ($post['pfb_els_cur_script'] ?? '');
	$state['content'] = pfb_sanitize_text_area((string) ($post['pfb_els_content'] ?? ''));
	if (isset($post['pfb_els_create'])) {
		$group = (string) ($post['pfb_els_new_group'] ?? '');
		$core = (string) ($post['pfb_els_new_core'] ?? '');
		$lang = (string) ($post['pfb_els_new_lang'] ?? '');
		$name = pfb_list_script_compose_filename($group, $core, $lang);
		$path = ($name !== NULL) ? pfb_hook_editor_path($name, $dir ?? pfb_list_script_dir()) : NULL;
		if ($path === NULL) {
			$state['errors'][] = gettext('Invalid new-script fields: Name must be letters, digits, and underscores only, and Language must be Starlark, Shell or Python.');
		} elseif (($handle = @fopen($path, 'x')) === FALSE) {
			$state['errors'][] = gettext('A list script with that name already exists, or the list-script folder is not writable -- pick a different Name.');
		} elseif (!pfb_list_script_create($handle, $path, pfb_list_script_template($group, $lang))) {
			$state['errors'][] = gettext('Failed to write the list script -- check that the list-script folder is writable.');
		} else {
			$state['redirect'] = $page . http_build_query(['group' => $group, 'script' => $name]);
			return $state;
		}
		$state['new_group'] = $group;
		$state['new_core'] = $core;
		$state['new_lang'] = pfb_hook_editor_lang_for('', $lang);
	} elseif (($post['pfb_els_delete'] ?? '') !== '') {
		$script = (string) ($post['pfb_els_del_script'] ?? '');
		if (pfb_list_script_delete($script, (string) ($post['pfb_els_del_group'] ?? ''), $dir)) {
			$state['redirect'] = $page . http_build_query(['deleted' => $script]);
			return $state;
		}
		$state['errors'][] = gettext('That list script could not be deleted -- reload the page and try again.');
	} elseif (isset($post['pfb_els_save'])) {
		$path = pfb_list_script_valid($state['sel_script'], $state['sel_group'], $dir)
			? pfb_hook_editor_path($state['sel_script'], $dir ?? pfb_list_script_dir()) : NULL;
		if ($path === NULL) {
			$state['errors'][] = gettext('Select a valid, existing list script before saving (load it from the picker above first).');
		} elseif (!pfb_list_script_write($path, $state['content'])) {
			$state['errors'][] = gettext('Failed to save the list script -- check that the list-script folder is writable.');
		} else {
			$state['redirect'] = $page . http_build_query(['group' => $state['sel_group'], 'script' => $state['sel_script'], 'saved' => '1']);
			return $state;
		}
	}
	return $state;
}

/** Removes the list script $script of $group: only one pfb_list_scripts() lists, and only for a full administrator. */
function pfb_list_script_delete(string $script, string $group, ?string $dir = null): bool
{
	if (function_exists('isAllowedPage') && !isAllowedPage('diag_command.php')) {
		return FALSE;
	}
	if (!pfb_list_script_valid($script, $group, $dir)) {
		return FALSE;
	}
	// the directory entry the admin named, never what a symlink in the folder resolves to
	$removed = @unlink(realpath($dir ?? pfb_list_script_dir()) . '/' . $script);
	$logged = str_replace(["\r", "\n"], ' ', $script);
	pfb_logger($removed ? "[ pfB List Script ] deleted '{$logged}'\n" : "[ pfB List Script ] failed to delete '{$logged}'\n", $removed ? 1 : 2);
	return $removed;
}
