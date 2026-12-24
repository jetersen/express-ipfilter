import { defineConfig } from 'vite-plus'

export default defineConfig({
  pack: {
    entry: ['src/index.ts'],
    format: ['esm', 'cjs'],
    dts: true,
    fixedExtension: false,
    sourcemap: true,
    clean: true,
    failOnWarn: true,
    deps: {
      neverBundle: ['express'],
    },
  },
  fmt: {
    semi: false,
    singleQuote: true,
    bracketSpacing: true,
    ignorePatterns: ['dist/**', 'coverage/**'],
  },
  lint: {
    ignorePatterns: ['dist/**', 'coverage/**'],
    plugins: ['typescript', 'unicorn', 'oxc', 'node', 'import', 'promise', 'vitest'],
    categories: {
      correctness: 'error',
      suspicious: 'warn',
      perf: 'warn',
    },
    options: {
      typeAware: true,
      typeCheck: true,
    },
    overrides: [
      {
        files: ['test/**/*.ts'],
        rules: {
          'vitest/expect-expect': [
            'error',
            { assertFunctionNames: ['expect', 'expectAllowed', 'expectDenied'] },
          ],
          'typescript/no-unsafe-type-assertion': 'off',
        },
      },
    ],
  },
  staged: {
    '*': 'vp check --fix',
  },
  test: {
    include: ['test/**/*.spec.ts'],
    coverage: {
      provider: 'v8',
      include: ['src/**'],
      exclude: ['src/index.ts'],
      thresholds: {
        lines: 100,
        statements: 100,
        functions: 100,
        branches: 100,
      },
    },
  },
})
