export async function register() {
  if (process.env.NEXT_RUNTIME === 'nodejs') {
    const { startPostureSweepTimer } = await import('@/lib/server/posture-sweep');
    startPostureSweepTimer();
  }
}
