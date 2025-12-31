import React, { useState } from 'react';
import { ITokenData } from '../../../shared/types';
import { RiskScoreCard } from './RiskScoreCard';
import { TimelineView } from './TimelineView';
import { formatJSON, copyToClipboard } from '../../../shared/utils';
import { TokenActivity } from './TokenActivity';
import { Lock, ShieldCheck, BookOpen } from 'lucide-react';

interface Props {
  token: ITokenData;
  onClose: () => void;
  onSendToRepeater: (token: ITokenData) => void;
}

export const TokenDetails: React.FC<Props> = ({ token, onClose, onSendToRepeater }) => {
  const [activeTab, setActiveTab] = useState<'overview' | 'payload' | 'header' | 'semantics' | 'activity'>('overview');
  const [showCopyFeedback, setShowCopyFeedback] = useState(false);

  const isJWE = token.tokenType === 'JWE';

  // تابع تولید متن برای هوش مصنوعی (Updated for Standards)
  const handleCopyIssues = async () => {
    if (token.securityIssues.length === 0) return;

    const promptText = [
      `I am analyzing a ${token.tokenType} (JSON Web ${isJWE ? 'Encryption' : 'Signature'}) Token with the following characteristics:`,
      `- Algorithm: ${token.header.alg}`,
      isJWE ? `- Encryption: ${token.header.enc}` : '',
      `- Source: ${token.source}`,
      !isJWE ? `- Privilege Level: ${token.claimAnalysis.privilegeAnalysis.privilegeLevel}` : '',
      `\nIt has the following security issues. Please explain the risks, referenced standards, and provide remediation steps for each:`,
      `\n${token.securityIssues.map((issue, index) => {
         const standards = [];
         if (issue.standards?.asvs?.length) standards.push(`ASVS: ${issue.standards.asvs.join(', ')}`);
         if (issue.standards?.jwtBcp?.length) standards.push(`JWT BCP: ${issue.standards.jwtBcp.join(', ')}`);
         
         return `${index + 1}. [${issue.severity.toUpperCase()}] ${issue.message}\n   Code: ${issue.code}\n   Description: ${issue.description}\n   ${standards.length ? `Standards: ${standards.join(' | ')}` : ''}`;
      }).join('\n\n')}`
    ].join('\n');

    await copyToClipboard(promptText);
    setShowCopyFeedback(true);
    setTimeout(() => setShowCopyFeedback(false), 2000);
  };

  return (
    <div className="h-full flex flex-col bg-gray-900 animate-fadeIn">
      {/* Header / Navigation */}
      <div className="flex items-center justify-between p-4 border-b border-gray-700 bg-gray-800">
        <div className="flex items-center gap-4">
          <button onClick={onClose} className="text-gray-400 hover:text-white text-xl">
            ← Back
          </button>
          <div>
            <h2 className="text-lg font-bold text-white flex items-center gap-2">
              {isJWE ? 'Encrypted Token (JWE)' : 'Token Details'}
              {isJWE && <Lock className="w-4 h-4 text-purple-400" />}
              <span className={`px-2 py-0.5 rounded text-xs border ${
                token.riskScore.grade === 'A' ? 'bg-green-900/50 border-green-500 text-green-300' : 
                'bg-red-900/50 border-red-500 text-red-300'
              }`}>
                Grade {token.riskScore.grade}
              </span>
            </h2>
            <div className="text-xs text-gray-500 font-mono">{token.id}</div>
          </div>
        </div>
        <div className="flex gap-2">
          <button 
            onClick={() => onSendToRepeater(token)}
            className="px-3 py-1 bg-blue-600 hover:bg-blue-700 text-white text-sm rounded transition-colors"
          >
            ⚔️ Attack
          </button>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex border-b border-gray-700 bg-gray-800/50">
        {['overview', 'payload', 'header', 'semantics', 'activity'].map((tab) => (
          <button
            key={tab}
            onClick={() => setActiveTab(tab as any)}
            className={`px-6 py-3 text-sm font-medium capitalize transition-colors ${
              activeTab === tab 
                ? 'text-white border-b-2 border-red-500 bg-gray-800' 
                : 'text-gray-400 hover:text-white hover:bg-gray-800'
            }`}
          >
            {tab}
          </button>
        ))}
      </div>

      {/* Content */}
      <div className="flex-1 overflow-auto p-6">
        
        {/* TAB: OVERVIEW */}
        {activeTab === 'overview' && (
          <div className="grid grid-cols-2 gap-6">
            <div className="space-y-6">
              <section>
                <h3 className="text-sm font-bold text-gray-400 uppercase mb-3">Security Score</h3>
                <RiskScoreCard score={token.riskScore} />
              </section>

              <section>
                {/* Header Section with Copy Button */}
                <div className="flex justify-between items-center mb-3">
                  <h3 className="text-sm font-bold text-gray-400 uppercase">Detected Issues</h3>
                  {token.securityIssues.length > 0 && (
                    <button 
                      onClick={handleCopyIssues}
                      className={`text-xs flex items-center gap-1 transition-colors px-2 py-1 rounded border ${
                        showCopyFeedback 
                          ? 'text-green-400 border-green-500 bg-green-900/20' 
                          : 'text-blue-400 border-blue-500/30 hover:bg-blue-900/20'
                      }`}
                    >
                      {showCopyFeedback ? (
                        <>✅ Copied for AI</>
                      ) : (
                        <>🤖 Copy for AI Analysis</>
                      )}
                    </button>
                  )}
                </div>

                <div className="space-y-2">
                  {token.securityIssues.map((issue, idx) => (
                    <div key={idx} className={`p-3 rounded border bg-opacity-10 ${
                      issue.severity === 'critical' ? 'bg-red-900 border-red-700 text-red-300' :
                      issue.severity === 'high' ? 'bg-orange-900 border-orange-700 text-orange-300' :
                      issue.severity === 'medium' ? 'bg-yellow-900 border-yellow-700 text-yellow-300' :
                      issue.severity === 'info' ? 'bg-purple-900 border-purple-700 text-purple-300' :
                      'bg-blue-900 border-blue-700 text-blue-300'
                    }`}>
                      <div className="flex justify-between">
                        <span className="font-bold text-sm">{issue.message}</span>
                        <span className="text-xs opacity-75">{issue.code}</span>
                      </div>
                      <p className="text-xs mt-1 opacity-80">{issue.description}</p>
                      
                      {/* Standards Badges */}
                      {(issue.standards?.asvs || issue.standards?.jwtBcp) && (
                        <div className="flex flex-wrap gap-2 mt-3 pt-2 border-t border-white/10">
                          {issue.standards.asvs?.map(std => (
                            <div key={std} className="flex items-center gap-1 text-[10px] bg-black/20 px-1.5 py-0.5 rounded border border-white/10 opacity-90" title="OWASP ASVS Standard">
                              <ShieldCheck className="w-3 h-3" />
                              <span className="font-mono">ASVS {std}</span>
                            </div>
                          ))}
                          {issue.standards.jwtBcp?.map(std => (
                            <div key={std} className="flex items-center gap-1 text-[10px] bg-black/20 px-1.5 py-0.5 rounded border border-white/10 opacity-90" title="JWT Best Current Practice">
                              <BookOpen className="w-3 h-3" />
                              <span className="font-mono">BCP: {std}</span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                  {token.securityIssues.length === 0 && (
                    <div className="text-green-500 text-sm flex items-center gap-2">
                      ✅ No security issues detected
                    </div>
                  )}
                </div>
              </section>
            </div>

            <div className="space-y-6">
              <section>
                <h3 className="text-sm font-bold text-gray-400 uppercase mb-3">Lifecycle & Timeline</h3>
                <TimelineView timeline={token.timeline} />
              </section>

              <section>
                <h3 className="text-sm font-bold text-gray-400 uppercase mb-3">Context Info</h3>
                <div className="bg-gray-800 rounded p-4 text-sm space-y-2">
                  <div className="flex justify-between">
                    <span className="text-gray-500">Type</span>
                    <span className="text-white font-bold">{token.tokenType}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-gray-500">Domain</span>
                    <span className="text-white">{token.domain}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-gray-500">Source</span>
                    <span className="text-white">{token.source}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-gray-500">Algorithm</span>
                    <span className="text-white font-mono">{token.header.alg}</span>
                  </div>
                  {isJWE && (
                    <div className="flex justify-between">
                      <span className="text-gray-500">Encryption</span>
                      <span className="text-white font-mono">{token.header.enc}</span>
                    </div>
                  )}
                  <div className="flex justify-between">
                    <span className="text-gray-500">Fingerprint</span>
                    <span className="text-white font-mono text-xs">{token.fingerprint.substring(0, 16)}...</span>
                  </div>
                </div>
              </section>
            </div>
          </div>
        )}

        {/* TAB: PAYLOAD */}
        {activeTab === 'payload' && (
          <div className="h-full flex flex-col">
             {isJWE ? (
               <div className="flex-1 flex flex-col items-center justify-center bg-gray-800/50 rounded border border-gray-700 border-dashed animate-fadeIn">
                  <Lock className="w-16 h-16 text-gray-600 mb-4" />
                  <h3 className="text-xl font-bold text-gray-300">Payload Encrypted</h3>
                  <p className="text-gray-500 mt-2 text-center max-w-md px-4">
                    This is a JWE token. The payload is encrypted with 
                    <span className="text-blue-400 font-mono mx-1">{token.header.enc}</span> 
                    algorithm and cannot be viewed or analyzed without the private key.
                  </p>
               </div>
             ) : (
               <>
                 <div className="flex justify-end mb-2">
                    <button onClick={() => copyToClipboard(formatJSON(token.payload))} className="text-xs text-blue-400 hover:text-white">Copy JSON</button>
                 </div>
                 <pre className="bg-gray-800 p-4 rounded text-sm font-mono text-green-400 overflow-auto flex-1 border border-gray-700">
                   {formatJSON(token.payload)}
                 </pre>
               </>
             )}
          </div>
        )}

        {/* TAB: HEADER */}
        {activeTab === 'header' && (
          <div className="h-full flex flex-col">
            <pre className="bg-gray-800 p-4 rounded text-sm font-mono text-blue-400 overflow-auto flex-1 border border-gray-700">
              {formatJSON(token.header)}
            </pre>
            <div className="mt-4">
              <h3 className="text-sm font-bold text-gray-400 uppercase mb-2">Raw Token</h3>
              <div className="bg-gray-800 p-3 rounded text-xs font-mono text-gray-500 break-all border border-gray-700">
                {token.raw}
              </div>
            </div>
          </div>
        )}

        {/* TAB: SEMANTICS */}
        {activeTab === 'semantics' && isJWE && (
          <div className="flex flex-col items-center justify-center h-64 text-gray-500">
             <span className="text-4xl mb-4">🙈</span>
             <h3 className="text-lg font-medium text-gray-400">Analysis Not Available</h3>
             <p className="text-sm mt-2">Semantic analysis requires access to the payload.</p>
          </div>
        )}

        {activeTab === 'semantics' && !isJWE && (
           <div className="space-y-4">
              
              {/* 1. Privilege Analysis */}
              <div className="bg-gray-800 p-4 rounded border border-gray-700">
                <h3 className="text-white font-bold mb-4 flex items-center gap-2">
                  <span>🔑</span> Privilege Analysis
                </h3>
                
                <div className="mb-4">
                  <div className="text-xs text-gray-500 uppercase mb-1">Privilege Level</div>
                  <div className="flex items-center gap-2">
                     <span className={`px-2 py-1 rounded text-sm font-bold capitalize ${
                        token.claimAnalysis.privilegeAnalysis.privilegeLevel === 'admin' || token.claimAnalysis.privilegeAnalysis.privilegeLevel === 'superuser'
                        ? 'bg-red-900 text-red-300'
                        : 'bg-green-900 text-green-300'
                     }`}>
                       {token.claimAnalysis.privilegeAnalysis.privilegeLevel}
                     </span>
                     {token.claimAnalysis.privilegeAnalysis.hasWildcard && (
                       <span className="text-red-400 text-xs font-bold border border-red-500 px-2 rounded">⚠️ Wildcard</span>
                     )}
                  </div>
                </div>
              </div>

              {/* 2. Token Binding */}
              <div className="bg-gray-800 p-4 rounded border border-gray-700">
                <h3 className="text-white font-bold mb-4 flex items-center gap-2">
                  <span>🔗</span> Token Binding
                </h3>
                
                <div className="grid grid-cols-2 gap-4">
                   <div>
                      <div className="text-xs text-gray-500 uppercase mb-1">Mechanism</div>
                      <div className={`text-sm font-mono ${
                         token.claimAnalysis.tokenBinding.isBound ? 'text-green-400' : 'text-yellow-400'
                      }`}>
                         {token.claimAnalysis.tokenBinding.mechanism.toUpperCase()}
                      </div>
                   </div>
                   <div>
                      <div className="text-xs text-gray-500 uppercase mb-1">Status</div>
                      {token.claimAnalysis.tokenBinding.isBound ? (
                         <span className="text-green-400 text-sm flex items-center gap-1">
                            🔒 Bound to Client
                         </span>
                      ) : (
                         <span className="text-yellow-400 text-sm flex items-center gap-1">
                            🔓 Bearer Token (Unbound)
                         </span>
                      )}
                   </div>
                </div>
              </div>

              {/* 3. OIDC Compliance */}
              <div className="bg-gray-800 p-4 rounded border border-gray-700">
                <h3 className="text-white font-bold mb-4 flex items-center gap-2">
                   <span>🆔</span> OIDC Compliance
                </h3>

                <div className="mb-4">
                   <div className="flex justify-between items-center mb-1">
                      <div className="text-xs text-gray-500 uppercase">Compliance Score</div>
                      <div className="text-xs font-bold">{token.claimAnalysis.oidcCompliance.complianceScore}%</div>
                   </div>
                   <div className="w-full bg-gray-700 h-2 rounded-full">
                      <div 
                        className={`h-full rounded-full ${token.claimAnalysis.oidcCompliance.complianceScore > 80 ? 'bg-green-500' : 'bg-orange-500'}`}
                        style={{width: `${token.claimAnalysis.oidcCompliance.complianceScore}%`}}
                      ></div>
                   </div>
                </div>

                {token.claimAnalysis.oidcCompliance.missingRequiredClaims.length > 0 ? (
                  <div className="p-3 bg-red-900/20 border border-red-900/50 rounded">
                    <span className="text-red-400 text-sm">Missing OIDC Claims:</span>
                    <div className="flex gap-2 mt-1 flex-wrap">
                      {token.claimAnalysis.oidcCompliance.missingRequiredClaims.map(c => (
                        <span key={c} className="text-xs bg-black/30 px-2 py-1 rounded text-red-200 font-mono">{c}</span>
                      ))}
                    </div>
                  </div>
                ) : (
                   <div className="text-green-500 text-sm">✅ Standard OIDC claims present</div>
                )}
              </div>

              {/* 4. Claim Coverage */}
              <div className="bg-gray-800 p-4 rounded border border-gray-700">
                <h3 className="text-white font-bold mb-4 flex items-center gap-2">
                  <span>📊</span> Claim Coverage
                </h3>
                
                <div className="mb-4">
                   <div className="flex justify-between items-center mb-1">
                      <div className="text-xs text-gray-500 uppercase">Standard Claim Score</div>
                      <div className="text-xs font-bold">{token.claimAnalysis.claimCoverage.coverageScore}%</div>
                   </div>
                   <div className="w-full bg-gray-700 h-2 rounded-full">
                      <div 
                        className={`h-full rounded-full ${token.claimAnalysis.claimCoverage.coverageScore > 80 ? 'bg-blue-500' : 'bg-gray-500'}`}
                        style={{width: `${token.claimAnalysis.claimCoverage.coverageScore}%`}}
                      ></div>
                   </div>
                </div>

                {token.claimAnalysis.claimCoverage.missingRecommended.length > 0 && (
                  <div className="p-3 bg-yellow-900/20 border border-yellow-900/50 rounded">
                    <span className="text-yellow-400 text-sm">Missing Recommended:</span>
                    <div className="flex gap-2 mt-1 flex-wrap">
                      {token.claimAnalysis.claimCoverage.missingRecommended.map(c => (
                        <span key={c} className="text-xs bg-black/30 px-2 py-1 rounded text-gray-300 font-mono">{c}</span>
                      ))}
                    </div>
                  </div>
                )}
              </div>

           </div>
        )}

        {/* TAB: ACTIVITY */}
        {activeTab === 'activity' && (
          <TokenActivity timeline={token.timeline} />
        )}
      </div>
    </div>
  );
};