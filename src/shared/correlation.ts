import { 
  ITokenData, 
  ITokenCorrelation, 
  ITokenGroup, 
  ITokenTimeline,
  ILifespanAnalysis,
  TokenSource
} from './types';
import { hashPayload, objectDiff } from './utils';

/**
 * Registry برای نگهداری ارتباطات
 */
export class CorrelationEngine {
  private tokens: Map<string, ITokenData> = new Map();
  private fingerprints: Map<string, string[]> = new Map(); // fingerprint -> token IDs
  private payloadHashes: Map<string, string[]> = new Map(); // payloadHash -> token IDs
  private jtiRegistry: Map<string, string[]> = new Map(); // jti -> token IDs
  private subjectRegistry: Map<string, string[]> = new Map(); // sub -> token IDs
  private groups: Map<string, ITokenGroup> = new Map();
  private correlations: ITokenCorrelation[] = [];

  /**
   * افزودن توکن جدید و تحلیل correlation
   */
  addToken(token: ITokenData): {
    isNew: boolean;
    correlations: ITokenCorrelation[];
    updatedTimeline: ITokenTimeline;
  } {
    const payloadHash = hashPayload(token.payload);
    const existingByFingerprint = this.fingerprints.get(token.fingerprint) || [];
    const newCorrelations: ITokenCorrelation[] = [];

    // بررسی duplicate (exact match)
    if (existingByFingerprint.length > 0) {
      // آپدیت timeline توکن موجود
      const existingToken = this.tokens.get(existingByFingerprint[0]);
      if (existingToken) {
        existingToken.timeline.lastSeen = Date.now();
        existingToken.timeline.usageCount++;
		existingToken.timeline.urlHistory.push({
		  url: token.url,
		  timestamp: Date.now(),
		  source: token.source
		});
        if (!existingToken.timeline.seenInSources.includes(token.source)) {
          existingToken.timeline.seenInSources.push(token.source);
        }
        if (!existingToken.timeline.seenInUrls.includes(token.url)) {
          existingToken.timeline.seenInUrls.push(token.url);
        }
        return {
          isNew: false,
          correlations: [],
          updatedTimeline: existingToken.timeline
        };
      }
    }

    // ذخیره توکن
    this.tokens.set(token.id, token);

    // ثبت در registries
    this.registerFingerprint(token.fingerprint, token.id);
    this.registerPayloadHash(payloadHash, token.id);
    
    if (token.payload.jti) {
      this.registerJti(token.payload.jti, token.id);
    }
    if (token.payload.sub) {
      this.registerSubject(token.payload.sub, token.id);
    }

    // تشخیص correlations
    newCorrelations.push(...this.detectCorrelations(token, payloadHash));

    // ساخت/آپدیت گروه
    this.updateGroup(token, payloadHash, newCorrelations);

    // ساخت timeline
    const timeline = this.buildTimeline(token);

    this.correlations.push(...newCorrelations);

    return {
      isNew: true,
      correlations: newCorrelations,
      updatedTimeline: timeline
    };
  }

  /**
   * تشخیص correlations
   */
  private detectCorrelations(token: ITokenData, payloadHash: string): ITokenCorrelation[] {
    const correlations: ITokenCorrelation[] = [];

    // 1. Same payload, different signature
    const samePayloadTokens = this.payloadHashes.get(payloadHash) || [];
    if (samePayloadTokens.length > 1) {
      const others = samePayloadTokens.filter(id => id !== token.id);
      others.forEach(otherId => {
        const other = this.tokens.get(otherId);
        if (other && other.signature !== token.signature) {
          correlations.push({
            groupId: `payload_${payloadHash.slice(0, 8)}`,
            tokens: [token.id, otherId],
            correlationType: 'same_payload_different_sig',
            confidence: 95,
            description: 'Same payload with different signatures detected',
            implications: [
              'Possible key rotation',
              'Multiple signing keys in use',
              'Potential signature bypass attempt'
            ]
          });
        }
      });
    }

    // 2. JTI Reuse
    if (token.payload.jti) {
      const sameJtiTokens = this.jtiRegistry.get(token.payload.jti) || [];
      if (sameJtiTokens.length > 1) {
        correlations.push({
          groupId: `jti_${token.payload.jti}`,
          tokens: sameJtiTokens,
          correlationType: 'jti_reuse',
          confidence: 100,
          description: `JTI "${token.payload.jti}" used in ${sameJtiTokens.length} tokens`,
          implications: [
            'Token replay possible',
            'JTI not being validated',
            'Potential security vulnerability'
          ]
        });
      }
    }

    // 3. Same subject, different tokens
    if (token.payload.sub) {
      const sameSubTokens = this.subjectRegistry.get(token.payload.sub) || [];
      if (sameSubTokens.length > 1) {
        // بررسی که آیا payload متفاوت است
        const uniquePayloads = new Set(
          sameSubTokens.map(id => {
            const t = this.tokens.get(id);
            return t ? hashPayload(t.payload) : '';
          })
        );
        
        if (uniquePayloads.size > 1) {
          correlations.push({
            groupId: `sub_${token.payload.sub}`,
            tokens: sameSubTokens,
            correlationType: 'same_subject_different_tokens',
            confidence: 85,
            description: `Subject "${token.payload.sub}" has ${uniquePayloads.size} different tokens`,
            implications: [
              'Multiple active sessions',
              'Token rotation in progress',
              'Potential privilege escalation if claims differ'
            ]
          });
        }
      }
    }

    // 4. Exp only change (token rotation)
    const fingerprints = Array.from(this.fingerprints.keys());
    for (const fp of fingerprints) {
      if (fp === token.fingerprint) continue;
      
      const tokenIds = this.fingerprints.get(fp) || [];
      for (const otherId of tokenIds) {
        const other = this.tokens.get(otherId);
        if (!other) continue;

        // بررسی که فقط exp تغییر کرده
        const diff = objectDiff(other.payload, token.payload);
        if (diff.added.length === 0 && 
            diff.removed.length === 0 && 
            diff.changed.length === 1 && 
            diff.changed[0] === 'exp') {
          correlations.push({
            groupId: `rotation_${token.payload.sub || token.fingerprint.slice(0, 8)}`,
            tokens: [token.id, otherId],
            correlationType: 'exp_only_change',
            confidence: 90,
            description: 'Token rotation detected (only exp changed)',
            implications: [
              'Token refresh mechanism working',
              'Check if old token is invalidated'
            ]
          });
        }
      }
    }

    // 5. Request/Response echo
    if (token.source === 'Response Body') {
      const requestTokens = Array.from(this.tokens.values()).filter(
        t => t.source === 'Header' || t.source === 'Request Body'
      );
      
      for (const reqToken of requestTokens) {
        if (reqToken.fingerprint === token.fingerprint && 
            Math.abs(reqToken.timestamp - token.timestamp) < 5000) {
          correlations.push({
            groupId: `echo_${token.fingerprint.slice(0, 8)}`,
            tokens: [token.id, reqToken.id],
            correlationType: 'request_response_echo',
            confidence: 85,
            description: 'Same token in request and response',
            implications: [
              'Token reflection detected',
              'Check for token leakage in error responses',
              'May indicate debug/logging exposure'
            ]
          });
        }
      }
    }

    // 6. Cross-endpoint reuse
    const sameTokenUrls = Array.from(this.tokens.values())
      .filter(t => t.fingerprint === token.fingerprint)
      .map(t => t.url);
    
    const uniqueEndpoints = new Set(sameTokenUrls.map(url => {
      try { return new URL(url).pathname; } catch { return url; }
    }));

    if (uniqueEndpoints.size > 3) {
      correlations.push({
        groupId: `multiuse_${token.fingerprint.slice(0, 8)}`,
        tokens: Array.from(this.tokens.values())
          .filter(t => t.fingerprint === token.fingerprint)
          .map(t => t.id),
        correlationType: 'cross_endpoint_reuse',
        confidence: 80,
        description: `Token used across ${uniqueEndpoints.size} different endpoints`,
        implications: [
          'High-value token detected',
          'Broader attack surface if compromised'
        ]
      });
    }

    // 7. Used after expiry
    if (token.payload.exp) {
      const now = Date.now() / 1000;
      if (token.payload.exp < now) {
        const sameTokenBeforeExpiry = Array.from(this.tokens.values())
          .find(t => t.fingerprint === token.fingerprint && t.timestamp / 1000 < token.payload.exp);
        
        if (sameTokenBeforeExpiry) {
          correlations.push({
            groupId: `expired_reuse_${token.fingerprint.slice(0, 8)}`,
            tokens: [token.id, sameTokenBeforeExpiry.id],
            correlationType: 'token_rotation',
            confidence: 100,
            description: 'Expired token still being used',
            implications: [
              'Token expiration not being validated',
              'Critical security vulnerability',
              'Possible indefinite session'
            ]
          });
        }
      }
    }

    return correlations;
  }

  /**
   * ساخت Timeline
   */
  private buildTimeline(token: ITokenData): ITokenTimeline {
    const now = Date.now();
    
    const lifespan = this.analyzeLifespan(token.payload);

    return {
		firstSeen: now,
		lastSeen: now,
		usageCount: 1,
		seenInSources: [token.source],
		seenInUrls: [token.url],
		urlHistory: [
			{
				url: token.url,
				timestamp: now,
				source: token.source
			}
		],
		isRotated: false,
		rotationHistory: [],
		lifespanAnalysis: lifespan
    };
  }

  /**
   * تحلیل Lifespan
   */
  private analyzeLifespan(payload: any): ILifespanAnalysis {
    const now = Date.now() / 1000;
    const exp = payload.exp;
    const iat = payload.iat;

    let totalLifespan: number | undefined;
    let remainingLife: number | undefined;
    let lifespanCategory: 'short' | 'medium' | 'long' | 'excessive' | 'unknown' = 'unknown';
    let isExpired = false;
    let usedAfterExpiry = false;
    let expiryDistanceFromNow = 0;

    if (exp) {
      expiryDistanceFromNow = exp - now;
      isExpired = exp < now;
      remainingLife = isExpired ? 0 : expiryDistanceFromNow;

      if (iat) {
        totalLifespan = exp - iat;
        
        // دسته‌بندی عمر
        if (totalLifespan < 3600) lifespanCategory = 'short'; // < 1h
        else if (totalLifespan < 86400) lifespanCategory = 'medium'; // < 1d
        else if (totalLifespan < 86400 * 30) lifespanCategory = 'long'; // < 30d
        else lifespanCategory = 'excessive'; // > 30d
      } else {
        // بدون iat، از فاصله تا حالا استفاده می‌کنیم
        if (expiryDistanceFromNow > 86400 * 365) lifespanCategory = 'excessive';
        else if (expiryDistanceFromNow > 86400 * 30) lifespanCategory = 'long';
        else if (expiryDistanceFromNow > 86400) lifespanCategory = 'medium';
        else if (expiryDistanceFromNow > 0) lifespanCategory = 'short';
      }
    }

    return {
      issuedAt: iat,
      expiresAt: exp,
      totalLifespan,
      remainingLife,
      lifespanCategory,
      isExpired,
      usedAfterExpiry,
      expiryDistanceFromNow
    };
  }

  /**
   * Register helpers
   */
  private registerFingerprint(fingerprint: string, tokenId: string) {
    const existing = this.fingerprints.get(fingerprint) || [];
    if (!existing.includes(tokenId)) {
      existing.push(tokenId);
      this.fingerprints.set(fingerprint, existing);
    }
  }

  private registerPayloadHash(hash: string, tokenId: string) {
    const existing = this.payloadHashes.get(hash) || [];
    if (!existing.includes(tokenId)) {
      existing.push(tokenId);
      this.payloadHashes.set(hash, existing);
    }
  }

  private registerJti(jti: string, tokenId: string) {
    const existing = this.jtiRegistry.get(jti) || [];
    if (!existing.includes(tokenId)) {
      existing.push(tokenId);
      this.jtiRegistry.set(jti, existing);
    }
  }

  private registerSubject(sub: string, tokenId: string) {
    const existing = this.subjectRegistry.get(sub) || [];
    if (!existing.includes(tokenId)) {
      existing.push(tokenId);
      this.subjectRegistry.set(sub, existing);
    }
  }

  /**
   * آپدیت گروه توکن‌ها
   */
  private updateGroup(token: ITokenData, payloadHash: string, correlations: ITokenCorrelation[]) {
    const groupId = token.payload.sub || payloadHash.slice(0, 12);
    
    let group = this.groups.get(groupId);
    
    if (!group) {
      group = {
        groupId,
        fingerprint: token.fingerprint,
        payloadHash,
        tokens: [],
        correlations: [],
        primaryToken: token.id,
        statistics: {
          totalUsage: 0,
          uniqueEndpoints: 0,
          uniqueDomains: 0,
          sources: [],
          timeSpan: 0,
          isActive: true
        }
      };
      this.groups.set(groupId, group);
    }

    group.tokens.push(token);
    group.correlations.push(...correlations);
    
    // آپدیت آمار
    const urls = group.tokens.map(t => t.url);
    const domains = group.tokens.map(t => t.domain);
    const sources = group.tokens.map(t => t.source);
    const timestamps = group.tokens.map(t => t.timestamp);

    group.statistics = {
      totalUsage: group.tokens.reduce((sum, t) => sum + t.timeline.usageCount, 0),
      uniqueEndpoints: new Set(urls.map(u => { try { return new URL(u).pathname; } catch { return u; }})).size,
      uniqueDomains: new Set(domains).size,
      sources: [...new Set(sources)] as TokenSource[],
      timeSpan: Math.max(...timestamps) - Math.min(...timestamps),
      isActive: Date.now() - Math.max(...timestamps) < 3600000 // فعال در ۱ ساعت گذشته
    };
  }

  /**
   * دریافت همه correlations
   */
  getCorrelations(): ITokenCorrelation[] {
    return this.correlations;
  }

  /**
   * دریافت همه گروه‌ها
   */
  getGroups(): ITokenGroup[] {
    return Array.from(this.groups.values());
  }

  /**
   * دریافت توکن‌های یک گروه
   */
  getGroupTokens(groupId: string): ITokenData[] {
    const group = this.groups.get(groupId);
    return group ? group.tokens : [];
  }

  /**
   * پاک کردن همه
   */
  clear() {
    this.tokens.clear();
    this.fingerprints.clear();
    this.payloadHashes.clear();
    this.jtiRegistry.clear();
    this.subjectRegistry.clear();
    this.groups.clear();
    this.correlations = [];
  }

  /**
   * Export state
   */
  export(): { tokens: ITokenData[], correlations: ITokenCorrelation[], groups: ITokenGroup[] } {
    return {
      tokens: Array.from(this.tokens.values()),
      correlations: this.correlations,
      groups: Array.from(this.groups.values())
    };
  }

  /**
   * Import state
   */
  import(data: { tokens: ITokenData[], correlations: ITokenCorrelation[], groups: ITokenGroup[] }) {
    this.clear();
    data.tokens.forEach(t => this.tokens.set(t.id, t));
    this.correlations = data.correlations;
    data.groups.forEach(g => this.groups.set(g.groupId, g));
    
    // بازسازی registries
    data.tokens.forEach(t => {
      this.registerFingerprint(t.fingerprint, t.id);
      this.registerPayloadHash(hashPayload(t.payload), t.id);
      if (t.payload.jti) this.registerJti(t.payload.jti, t.id);
      if (t.payload.sub) this.registerSubject(t.payload.sub, t.id);
    });
  }
}

// Instance singleton
export const correlationEngine = new CorrelationEngine();