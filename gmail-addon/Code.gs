function buildHome(e) {
  return buildHomeCard(getBackendBaseUrlOrNull());
}

function analyzeCurrentMessage(e) {
  try {
    const metadata = getCurrentMessageMetadata(e);
    GmailApp.setCurrentMessageAccessToken(metadata.accessToken);

    const message = GmailApp.getMessageById(metadata.messageId);
    const payload = buildAnalyzePayload(message, metadata.messageId);
    const result = postJson('/v1/analyze', payload);

    return buildResultCard(result);
  } catch (error) {
    return buildErrorCard(error);
  }
}
