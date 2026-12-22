"""Print the shell text of the CI step that audits every npm lock file. Input: the workflow file. No YAML library is needed: the step's block is cut out by its indentation."""
import sys
s = open(sys.argv[1], encoding='utf-8').read()
i = s.index('- name: npm audit (every lock file'); j = s.index('run: |\n', i) + 7
out = []
for line in s[j:].split('\n'):
    if line and not line.startswith(' ' * 10): break
    out.append(line[10:])
print('\n'.join(out))
