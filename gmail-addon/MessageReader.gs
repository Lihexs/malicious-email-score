const HEADER_NAMES = [
  'Authentication-Results',
  'ARC-Authentication-Results',
  'Received-SPF',
  'DKIM-Signature',
  'Return-Path',
  'From',
  'Reply-To',
  'Message-ID',
];

function buildAnalyzePayload(message, messageId) {
  const attachments = message.getAttachments().map((attachment) => {
    return {
      filename: attachment.getName(),
      mime_type: attachment.getContentType(),
      size: attachment.getSize(),
    };
  });

  return {
    message_id: messageId,
    subject: message.getSubject(),
    from_address: message.getFrom(),
    reply_to_address: message.getReplyTo(),
    date: message.getDate().toISOString(),
    headers: fetchMessageHeaders(messageId),
    text_body: message.getPlainBody(),
    html_body: message.getBody(),
    attachments,
  };
}

function fetchMessageHeaders(messageId) {
  const params = ['format=metadata']
    .concat(
      HEADER_NAMES.map(
        (name) => `metadataHeaders=${encodeURIComponent(name)}`,
      ),
    )
    .join('&');
  const url = `https://gmail.googleapis.com/gmail/v1/users/me/messages/${encodeURIComponent(
    messageId,
  )}?${params}`;

  try {
    const response = UrlFetchApp.fetch(url, {
      method: 'get',
      headers: {
        Authorization: `Bearer ${ScriptApp.getOAuthToken()}`,
      },
      muteHttpExceptions: true,
    });

    if (response.getResponseCode() >= 400) {
      return {
        'X-Header-Fetch-Status': `failed-${response.getResponseCode()}`,
      };
    }

    const payload = JSON.parse(response.getContentText());
    const headers = {};
    const gmailHeaders =
      payload && payload.payload && payload.payload.headers
        ? payload.payload.headers
        : [];

    gmailHeaders.forEach((header) => {
      if (!header.name || !header.value) {
        return;
      }

      headers[header.name] = headers[header.name]
        ? `${headers[header.name]}\n${header.value}`
        : header.value;
    });

    return headers;
  } catch (error) {
    return {
      'X-Header-Fetch-Status': 'failed',
    };
  }
}

function getCurrentMessageMetadata(e) {
  const metadata = (e && e.messageMetadata) || (e && e.gmail) || {};
  const accessToken = metadata.accessToken;
  const messageId = metadata.messageId;

  if (!accessToken || !messageId) {
    throw new Error('Missing Gmail message metadata from add-on event.');
  }

  return { accessToken, messageId };
}
