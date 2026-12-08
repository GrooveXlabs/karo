import fs from 'node:fs';
import path from 'node:path';
import { parse } from '@babel/parser';

const ROOT_DIR = process.cwd();
const MAX_NESTING_DEPTH = 3;
const ALLOWED_TRIVIAL_NUMBERS = new Set([0, 1, 2]);

const TARGET_DIRS = [
  'src/errors',
  'src/core/logging',
  'src/core/execution',
  'src/core/config',
  'src/core/plugins',
  'src/core/impact',
  'src/core/bypass',
  'src/core/cache',
  'src/core/secrets',
  'src/core/regression',
  'src/core/interop',
  'src/core/i18n',
];

const TARGET_FILES = [
  'src/core/verify/assertionEngine.ts',
  'src/cli/ux.ts',
];

function collectTsFiles() {
  const files = [];
  for (const relDir of TARGET_DIRS) {
    const absDir = path.resolve(ROOT_DIR, relDir);
    if (!fs.existsSync(absDir)) continue;
    for (const entry of fs.readdirSync(absDir, { withFileTypes: true })) {
      if (entry.isFile() && entry.name.endsWith('.ts') && !entry.name.endsWith('.d.ts')) {
        files.push(path.join(absDir, entry.name));
      }
    }
  }
  for (const relFile of TARGET_FILES) {
    const absFile = path.resolve(ROOT_DIR, relFile);
    if (fs.existsSync(absFile)) {
      files.push(absFile);
    }
  }
  return files.sort();
}

const FUNCTION_TYPES = new Set([
  'FunctionDeclaration',
  'FunctionExpression',
  'ArrowFunctionExpression',
  'ObjectMethod',
  'ClassMethod',
  'ClassPrivateMethod',
]);

const CONTROL_FLOW_TYPES = new Set([
  'IfStatement',
  'ForStatement',
  'ForInStatement',
  'ForOfStatement',
  'WhileStatement',
  'DoWhileStatement',
  'SwitchStatement',
  'TryStatement',
]);

const TYPE_ANNOTATION_TYPES = new Set([
  'TSLiteralType',
  'TSTypeReference',
  'TSIndexedAccessType',
  'TSTypeAliasDeclaration',
  'TSInterfaceDeclaration',
  'TSPropertySignature',
  'TSTypeLiteral',
  'TSUnionType',
  'TSIntersectionType',
  'TSArrayType',
  'TSTupleType',
]);

function forEachChildNode(node, fn) {
  if (!node || typeof node !== 'object') return;
  for (const [key, val] of Object.entries(node)) {
    if (key === 'loc' || key === 'start' || key === 'end' || key === 'extra' || key === 'comments' || key === 'leadingComments' || key === 'trailingComments' || key === 'innerComments') {
      continue;
    }
    if (Array.isArray(val)) {
      for (const item of val) {
        if (item && typeof item.type === 'string') fn(item, key);
      }
    } else if (val && typeof val.type === 'string') {
      fn(val, key);
    }
  }
}

function reportViolation(filePath, node, rule, message, violations) {
  const line = node.loc?.start?.line ?? 1;
  const col = (node.loc?.start?.column ?? 0) + 1;
  const rel = path.relative(ROOT_DIR, filePath).replace(/\\/g, '/');
  violations.push(`${rel}:${line}:${col} [${rule}] ${message}`);
}

function inspectFile(filePath) {
  const content = fs.readFileSync(filePath, 'utf8');
  const ast = parse(content, {
    sourceType: 'module',
    plugins: ['typescript'],
    errorRecovery: false,
  });
  const violations = [];

  function visit(node, parent, parentKey, depth, insideFunction, inNamedTopConst, inTypeContext) {
    if (!node || typeof node.type !== 'string') return;

    if (TYPE_ANNOTATION_TYPES.has(node.type)) {
      forEachChildNode(node, (child, k) => visit(child, node, k, depth, insideFunction, inNamedTopConst, true));
      return;
    }

    if (FUNCTION_TYPES.has(node.type)) {
      forEachChildNode(node, (child, k) => visit(child, node, k, 0, true, false, inTypeContext));
      return;
    }

    const isTopLevelConstDecl =
      !insideFunction &&
      node.type === 'VariableDeclaration' &&
      node.kind === 'const';

    const nextInNamedTopConst =
      isTopLevelConstDecl ||
      (!insideFunction && node.type === 'TSEnumDeclaration') ||
      (inNamedTopConst && node.type !== 'CallExpression');

    const isElseIf =
      node.type === 'IfStatement' &&
      parent?.type === 'IfStatement' &&
      parentKey === 'alternate';

    let nextDepth = depth;
    if (insideFunction && CONTROL_FLOW_TYPES.has(node.type) && !isElseIf) {
      nextDepth = depth + 1;
      if (nextDepth > MAX_NESTING_DEPTH) {
        reportViolation(
          filePath,
          node,
          'max-nesting',
          `Control-flow nesting depth ${nextDepth} exceeds max ${MAX_NESTING_DEPTH}.`,
          violations
        );
      }
    }

    if (node.type === 'ConditionalExpression') {
      if (node.consequent?.type === 'ConditionalExpression' || node.alternate?.type === 'ConditionalExpression') {
        reportViolation(filePath, node, 'no-nested-ternary', 'Nested ternary expressions are disallowed.', violations);
      }
    }

    if (node.type === 'SequenceExpression') {
      reportViolation(filePath, node, 'no-comma-operator', 'Comma operator is disallowed.', violations);
    }

    if (node.type === 'AssignmentExpression' && node.right?.type === 'AssignmentExpression') {
      reportViolation(filePath, node, 'no-chained-assignment', 'Chained assignment is disallowed.', violations);
    }

    if (node.type === 'BinaryExpression' && (node.operator === '==' || node.operator === '!=')) {
      reportViolation(filePath, node, 'no-loose-equality', 'Use strict equality (=== / !==) instead of == / !=.', violations);
    }

    if (
      node.type === 'UnaryExpression' &&
      node.operator === '!' &&
      node.argument?.type === 'UnaryExpression' &&
      node.argument.operator === '!'
    ) {
      reportViolation(filePath, node, 'no-double-negation', 'Use Boolean(x) instead of double-negation !!x.', violations);
    }

    if (node.type === 'NumericLiteral' && !inTypeContext && !inNamedTopConst) {
      const val = node.value;
      const isNegativeOne =
        val === 1 &&
        parent?.type === 'UnaryExpression' &&
        parent.operator === '-';
      if (!ALLOWED_TRIVIAL_NUMBERS.has(val) && !isNegativeOne) {
        reportViolation(
          filePath,
          node,
          'no-magic-numbers',
          `Unexplained numeric literal '${node.value}'; extract to a named const.`,
          violations
        );
      }
    }

    forEachChildNode(node, (child, k) => visit(child, node, k, nextDepth, insideFunction, nextInNamedTopConst, inTypeContext));
  }

  visit(ast.program, null, null, 0, false, false, false);
  return violations;
}

const files = collectTsFiles();
const allViolations = [];
for (const file of files) {
  allViolations.push(...inspectFile(file));
}

if (allViolations.length > 0) {
  console.error(`Readability lint failed with ${allViolations.length} violation(s):`);
  for (const v of allViolations) {
    console.error(`  ${v}`);
  }
  process.exit(1);
}

console.log(`Readability lint passed across ${files.length} file(s).`);
