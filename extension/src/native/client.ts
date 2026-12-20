import browser from 'webextension-polyfill';
import type { NativeRequest, NativeResponse } from '../types/models';
import { logger } from '../utils/logger';

const HOST_NAME = 'com.sessionseal.helper';

export async function sendNativeRequest(req: NativeRequest): Promise<NativeResponse> {
  try {
    const response = (await browser.runtime.sendNativeMessage(HOST_NAME, req)) as unknown;
    if (!response || typeof response !== 'object' || !('ok' in response)) {
      logger.error('native_invalid_response', { op: req.op });
      return {
        ok: false,
        errorCode: 'SS-E009',
        message: 'Native helper returned an invalid response.',
      };
    }
    return response as NativeResponse;
  } catch (err) {
    logger.error('native_unreachable', {
      op: req.op,
      error: err instanceof Error ? err.message : 'unknown',
    });
    return {
      ok: false,
      errorCode: 'SS-E001',
      message: 'SessionSeal native helper is not installed or unreachable.',
    };
  }
}
