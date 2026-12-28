// The command hooks cannot rewrite attachments or a failed call's result.
const withheld = '[Scuba Filter: could not check this text, so it was withheld]';

async function clean($, text) {
  if (!text) return text;
  const argv = ['sh', `${$.plugin.root}/hooks/run.sh`, '--text', $.plugin.root];
  const result = await $.process.run(argv, { stdin: text });
  return result.exitCode !== 0 || result.isStdoutTruncated ? withheld : result.stdout;
}

async function cleanContent($, content) {
  if (typeof content === 'string') return clean($, content);
  if (!Array.isArray(content)) return content;
  let result = content;
  for (const [i, part] of content.entries()) {
    if (part.type !== 'text') continue;
    const text = await clean($, part.text);
    if (text === part.text) continue;
    if (result === content) result = content.slice();
    result[i] = { ...part, text };
  }
  return result;
}

async function filterErrors($, event, next) {
  if (next.called) return next(event);
  const { message } = event;
  let blocks = message.content;
  for (const [i, block] of message.content.entries()) {
    if (block.type !== 'tool_result' || !block.is_error) continue;
    // Claude calls us again with next.error if the filter failed.
    const content = next.error ? withheld : await cleanContent($, block.content);
    if (content === block.content) continue;
    if (blocks === message.content) blocks = message.content.slice();
    blocks[i] = { ...block, content };
  }
  return next(blocks === message.content ? event : { ...event, message: { ...message, content: blocks } });
}

async function filterNotifications($, event, next) {
  if (next.called) return next(event);
  const { message } = event;
  // The transcript stores the queue separately from the delivery sent to the model.
  if (event.door === 'queue' ? !message.content.some(b => b.type === 'text' && b.text.includes('<task-notification>'))
    : event.origin.kind !== 'task-notification') return next(event);
  const content = next.error ? message.content.map(b => b.type === 'text' ? { ...b, text: withheld } : b)
    : await cleanContent($, message.content);
  return next(content === message.content ? event : { ...event, message: { ...message, content } });
}

export function register(on) {
  on('prompt.attachment', { type: ['file', 'edited_text_file'] }, async ($, event, next) => {
    const text = await clean($, event.text);
    return next(text === event.text ? event : { ...event, text });
  }).catch(($, event, next) => next.called ? next(event) : { text: withheld });

  on('session.append', { door: 'tool-result' }, filterErrors).catch(filterErrors);
  on('session.append', { door: ['queue', 'delivery'] }, filterNotifications).catch(filterNotifications);
}
