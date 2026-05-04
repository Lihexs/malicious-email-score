const BACKEND_BASE_URL_PROPERTY = 'BACKEND_BASE_URL';

function postJson(path, payload) {
  const url = `${getBackendBaseUrl()}${path}`;
  const response = UrlFetchApp.fetch(url, {
    method: 'post',
    contentType: 'application/json',
    headers: {
      'ngrok-skip-browser-warning': '1',
    },
    payload: JSON.stringify(payload),
    muteHttpExceptions: true,
  });

  const status = response.getResponseCode();
  const body = response.getContentText();
  if (status >= 400) {
    throw new Error(`Backend returned HTTP ${status}: ${body.slice(0, 300)}`);
  }

  try {
    return JSON.parse(body);
  } catch (error) {
    throw new Error(`Backend returned invalid JSON: ${body.slice(0, 300)}`);
  }
}

function getBackendBaseUrl() {
  const value = getBackendBaseUrlOrNull();
  if (!value) {
    throw new Error(
      `Missing Script Property ${BACKEND_BASE_URL_PROPERTY}. Set it to your ngrok or deployed backend URL.`,
    );
  }
  return value;
}

function getBackendBaseUrlOrNull() {
  const configured = PropertiesService.getScriptProperties().getProperty(
    BACKEND_BASE_URL_PROPERTY,
  );

  if (!configured) {
    return null;
  }

  return normalizeBackendBaseUrl(configured);
}

function normalizeBackendBaseUrl(value) {
  return String(value || '').trim().replace(/\/+$/, '');
}
