import { expect, test } from 'claude-code/testing';

const file = { type: 'file', origin: { kind: 'engine' }, text: 'unchecked' } as const;
const ok = { type: 'tool_result', tool_use_id: 'a', content: 'success' };
const failed = { type: 'tool_result', tool_use_id: 'b', is_error: true, content: 'unchecked' };
const row = {
  door: 'tool-result' as const, origin: { kind: 'tool' as const, tool: 'Bash' }, uuid: 'test-row',
  message: { type: 'user' as const, role: 'user' as const, content: [ok, failed] },
};

test('a process that cannot start exposes neither file nor error text', async ($, on) => {
  on('process.run', () => ({ deny: 'unavailable' }));
  on('prompt.attachment', ($, e) => ({ text: e.text }));
  const attachment = await $.prompt.attachment(file);
  expect(attachment.text).toContain('withheld');
  expect(attachment.text).not.toContain('unchecked');
  const result = await $.session.append(row);
  expect(result.message?.content).toEqual([ok, { ...failed, content: attachment.text }]);
});

test('a truncated filter response never replaces a file with partial output', async ($, on) => {
  on('process.run', () => ({
    value: {
      exitCode: 0, stdout: 'partial output', stderr: '', isStdoutTruncated: true, isStderrTruncated: false,
    }
  }));
  on('prompt.attachment', ($, e) => ({ text: e.text }));
  const result = await $.prompt.attachment({ ...file, type: 'edited_text_file' });
  expect(result.text).toContain('withheld');
  expect(result.text).not.toContain('partial output');
});

test('a failed result keeps its ID, error flag and text blocks beside a successful result', async ($, on) => {
  on('process.run', ($, e) => ({
    value: {
      exitCode: 0, stdout: e.init?.stdin === 'unchecked' ? 'masked' : e.init?.stdin ?? '',
      stderr: '', isStdoutTruncated: false, isStderrTruncated: false,
    }
  }));
  const status = { type: 'text', text: 'Exit code 3' };
  const error = { ...failed, content: [status, { type: 'text', text: 'unchecked' }] };
  const result = await $.session.append({ ...row, message: { ...row.message, content: [ok, error] } });
  expect(result.message?.content).toEqual([ok, { ...failed, content: [status, { type: 'text', text: 'masked' }] }]);
});
