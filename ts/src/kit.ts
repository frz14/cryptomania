// The few @solana/kit calls the hosted node (../../site/src) needs. It has no node_modules of its
// own, so it takes them from here and both sides share one copy.
export {
  address,
  createDefaultRpcTransport,
  createKeyPairSignerFromBytes,
  createSolanaRpcFromTransport,
  generateKeyPairSigner,
  getBase64Encoder,
  isAddress,
  isSolanaError,
  SOLANA_ERROR__RPC__TRANSPORT_HTTP_ERROR,
  type Address,
  type KeyPairSigner,
  type RpcTransport,
  type Signature,
  type TransactionSigner,
} from '@solana/kit';
