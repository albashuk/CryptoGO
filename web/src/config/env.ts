export type AppEnv = 'local' | 'staging' | 'production';

function resolveAppEnv(): AppEnv {
  const configured = import.meta.env.VITE_APP_ENV;
  if (configured === 'staging' || configured === 'production' || configured === 'local') {
    return configured;
  }
  return import.meta.env.DEV ? 'local' : 'production';
}

export const APP_ENV: AppEnv = resolveAppEnv();
export const IS_STAGING = APP_ENV === 'staging';
export const IS_LOCAL = APP_ENV === 'local';
export const SHOW_WIP_PROTOCOLS = APP_ENV !== 'production';
