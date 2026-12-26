/** Which app this binary is: the VeriChar Companion (default) or the standalone VeriPro app. */
export type AppProduct = 'verichar' | 'veripro';

export function productFrom(extraProduct: unknown, envProduct: string | undefined): AppProduct {
  if (extraProduct === 'veripro' || envProduct === 'veripro') return 'veripro';
  return 'verichar';
}
