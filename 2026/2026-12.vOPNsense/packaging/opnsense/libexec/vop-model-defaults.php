<?php
/*
 * Requirements: CFG-001, REQ-005, SEC-001
 * COPYRIGHT (c) 2026 by Alisson Sol et al.
 * GUID 42f00499-64ea-4cb1-8823-88bbb4c6b456
 *
 * vOPNsense: completes the OPNsense model sections that vop-guestd merged
 * into /conf/config.xml with the model defaults (design 11.4).
 *
 * Usage: php vop-model-defaults.php <xpath>...   (run by vop-guestd, fixed argv)
 *
 * configd's templates read config.xml directly. A model section that lacks
 * containers the model always writes makes them fail (live OPNsense 26.7:
 * OPNsense/Proxy squid.conf "has no attribute 'acl'", Unbound "'acls'").
 * Every model whose <mount> is one of the xpaths or lies below one is
 * loaded and saved through OPNsense's own MVC layer, which writes the
 * complete model (defaults for missing fields) and saves config.xml under
 * its lock with a backup.
 *
 * Fail closed (the rendered sections are security settings):
 *  - every model is validated in full; any validation message about a
 *    persisted node aborts without saving (exit 3). Messages about virtual
 *    nodes (entries a model adds at load time and never saves) are ignored;
 *  - re-serializing through a model drops every element the model does not
 *    know. Before saving, every leaf of the merged sections is compared with
 *    the re-serialized document: a leaf that was dropped or whose value
 *    changed (e.g. a field name that is wrong for this OPNsense release)
 *    aborts without saving (exit 3), with the paths on stderr. Fields the
 *    model adds (its defaults) are allowed.
 * vop-guestd then rolls the apply back. Prints the completed model classes;
 * exit 2 on invalid arguments.
 */

require_once('/usr/local/opnsense/mvc/script/load_phalcon.php');

use OPNsense\Core\Config;

/* Longest list of paths reported on stderr. */
const VOP_MAX_REPORTED = 40;

/*
 * Collects the leaves of $node as path => text, and every element path in
 * $elements. Repeated siblings are keyed by their uuid attribute (array
 * items) or by their position among same-name siblings.
 */
function vop_walk(SimpleXMLElement $node, string $prefix, array &$leaves, array &$elements)
{
    $elements[$prefix] = true;
    $children = $node->children();
    if (count($children) === 0) {
        $leaves[$prefix] = (string)$node;
        return;
    }
    $seen = [];
    foreach ($children as $name => $child) {
        $uuid = (string)$child['uuid'];
        if ($uuid !== '') {
            $key = $name . '[uuid=' . $uuid . ']';
        } else {
            $seen[$name] = ($seen[$name] ?? 0) + 1;
            $key = $name . '[' . $seen[$name] . ']';
        }
        vop_walk($child, $prefix . '/' . $key, $leaves, $elements);
    }
}

/* The element at $xpath below the config root, or null. */
function vop_section(SimpleXMLElement $root, string $xpath)
{
    $node = $root;
    foreach (explode('/', $xpath) as $part) {
        if (!isset($node->$part)) {
            return null;
        }
        $node = $node->$part;
    }
    return $node;
}

/* Leaves and element paths of every xpath in the current config object. */
function vop_snapshot(array $xpaths): array
{
    $leaves = [];
    $elements = [];
    $root = Config::getInstance()->object();
    foreach ($xpaths as $xpath) {
        $node = vop_section($root, $xpath);
        if ($node !== null) {
            vop_walk($node, $xpath, $leaves, $elements);
        }
    }
    return [$leaves, $elements];
}

/*
 * True when the node a validation message refers to, or one of its
 * ancestors, is virtual (added by the model at load time, never written to
 * config.xml). An unresolvable reference is not virtual (fail closed).
 */
function vop_is_virtual($model, string $field): bool
{
    $node = $field === '' ? null : $model->getNodeByReference($field);
    while ($node !== null) {
        if (method_exists($node, 'getInternalIsVirtual') && $node->getInternalIsVirtual()) {
            return true;
        }
        $node = method_exists($node, 'getParentNode') ? $node->getParentNode() : null;
    }
    return false;
}

function vop_fail(string $summary, array $details)
{
    fwrite(STDERR, $summary . "\n");
    foreach (array_slice($details, 0, VOP_MAX_REPORTED) as $d) {
        fwrite(STDERR, '  ' . $d . "\n");
    }
    if (count($details) > VOP_MAX_REPORTED) {
        fwrite(STDERR, '  ... ' . (count($details) - VOP_MAX_REPORTED) . " more\n");
    }
    exit(3);
}

$xpaths = array_slice($argv, 1);
foreach ($xpaths as $xpath) {
    if (!preg_match('#^[A-Za-z0-9_]+(/[A-Za-z0-9_]+)*$#', $xpath)) {
        fwrite(STDERR, "invalid xpath\n");
        exit(2);
    }
}

list($before, $unused) = vop_snapshot($xpaths);

$base = '/usr/local/opnsense/mvc/app/models/';
$files = [];
foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($base)) as $f) {
    if (strtolower(substr($f->getPathname(), -4)) === '.xml') {
        $files[] = $f->getPathname();
    }
}
sort($files);

$done = [];
foreach ($files as $path) {
    $xml = @simplexml_load_file($path);
    if ($xml === false || !isset($xml->mount)) {
        continue;
    }
    $mount = trim((string)$xml->mount, '/');
    $wanted = false;
    foreach ($xpaths as $xpath) {
        if ($mount === $xpath || strpos($mount, $xpath . '/') === 0) {
            $wanted = true;
        }
    }
    if (!$wanted) {
        continue;
    }
    $class = str_replace('/', '\\', substr($path, strlen($base), -4));
    if (!class_exists($class)) {
        continue;
    }
    try {
        $model = new $class();
        // Full model validation: the merged values were loaded from
        // config.xml, so a validation of changed fields only would check
        // nothing. Messages about virtual nodes are not ours: the models add
        // non-persisted entries at load time (live 26.7: the Alias model's
        // internal __wan_network/__lan_network aliases fail their own name
        // check); every other message aborts without saving.
        $relevant = [];
        foreach ($model->performValidation(true) as $msg) {
            $field = (string)$msg->getField();
            if (!vop_is_virtual($model, $field)) {
                $relevant[] = "[{$field}] " . $msg->getMessage();
            }
        }
        if (count($relevant) > 0) {
            vop_fail("model validation failed for {$class}", $relevant);
        }
        // Validated above; serialize the complete model without the
        // full-model check that would trip over the virtual nodes again.
        $model->serializeToConfig(false, true);
    } catch (\Throwable $e) {
        $lines = array_values(array_filter(array_map('trim', explode("\n", $e->getMessage()))));
        vop_fail("model validation failed for {$class}", $lines);
    }
    $done[] = $class;
}

list($after, $elements) = vop_snapshot($xpaths);
$lost = [];
foreach ($before as $leaf => $value) {
    if ($value === '') {
        // An empty element may become a container filled with defaults.
        if (!isset($elements[$leaf])) {
            $lost[] = "{$leaf}: dropped";
        }
    } elseif (!array_key_exists($leaf, $after)) {
        $lost[] = "{$leaf}: dropped";
    } elseif ($after[$leaf] !== $value) {
        $lost[] = "{$leaf}: changed";
    }
}
if (count($lost) > 0) {
    vop_fail(count($lost) . ' rendered setting(s) dropped or changed by the OPNsense models', $lost);
}

if (count($done) > 0) {
    Config::getInstance()->save();
}
echo implode(' ', $done) . "\n";
