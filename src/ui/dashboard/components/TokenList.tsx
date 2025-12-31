import React, { useState, useMemo } from 'react';
import { ITokenData } from '../../../shared/types';
import { formatDate } from '../../../shared/utils';
import { ArrowUpDown, ArrowUp, ArrowDown, Lock } from 'lucide-react';

interface Props {
  tokens: ITokenData[];
  onSelect: (id: string) => void;
  onDelete: (id: string) => void;
}

// تعریف کلیدهای مرتب‌سازی
type SortKey = 'grade' | 'domain' | 'source' | 'issues' | 'time';
type SortDirection = 'asc' | 'desc';

export const TokenList: React.FC<Props> = ({ tokens, onSelect, onDelete }) => {
  // وضعیت مرتب‌سازی
  const [sortConfig, setSortConfig] = useState<{ key: SortKey; direction: SortDirection }>({
    key: 'time', // پیش‌فرض: جدیدترین‌ها اول
    direction: 'desc'
  });

  // هندلر تغییر نحوه مرتب‌سازی
  const handleSort = (key: SortKey) => {
    setSortConfig((current) => ({
      key,
      direction: current.key === key && current.direction === 'desc' ? 'asc' : 'desc',
    }));
  };

  // محاسبات مرتب‌سازی (Memoized)
  const sortedTokens = useMemo(() => {
    const sorted = [...tokens];

    sorted.sort((a, b) => {
      let comparison = 0;

      switch (sortConfig.key) {
        case 'grade':
          // مقایسه الفبایی گریدها
          comparison = a.riskScore.grade.localeCompare(b.riskScore.grade);
          break;
        
        case 'domain':
          comparison = a.domain.localeCompare(b.domain);
          break;
        
        case 'source':
          comparison = a.source.localeCompare(b.source);
          break;
        
        case 'time':
          comparison = a.timeline.lastSeen - b.timeline.lastSeen;
          break;
          
        case 'issues':
          // محاسبه وزن برای مشکلات (Critical وزن بیشتری دارد)
          const scoreA = (a.riskScore.criticalCount * 1000) + (a.riskScore.highCount * 100) + (a.riskScore.mediumCount * 10);
          const scoreB = (b.riskScore.criticalCount * 1000) + (b.riskScore.highCount * 100) + (b.riskScore.mediumCount * 10);
          comparison = scoreA - scoreB;
          break;
      }

      return sortConfig.direction === 'asc' ? comparison : -comparison;
    });

    return sorted;
  }, [tokens, sortConfig]);

  // کامپوننت کمکی برای آیکون‌های سورت
  const SortIcon = ({ columnKey }: { columnKey: SortKey }) => {
    if (sortConfig.key !== columnKey) return <ArrowUpDown className="w-3 h-3 opacity-30 ml-1" />;
    return sortConfig.direction === 'asc' 
      ? <ArrowUp className="w-3 h-3 text-blue-400 ml-1" /> 
      : <ArrowDown className="w-3 h-3 text-blue-400 ml-1" />;
  };

  // استایل مشترک هدرها
  const headerClass = "col-span-2 flex items-center cursor-pointer hover:text-white select-none transition-colors";

  if (tokens.length === 0) {
    return <div className="p-10 text-center text-gray-500">No tokens found</div>;
  }

  return (
    <div className="flex-1 overflow-auto p-4 space-y-2">
      {/* Table Header */}
      <div className="grid grid-cols-12 text-xs text-gray-500 px-4 mb-2 uppercase font-bold border-b border-gray-800 pb-2">
        <div 
          className="col-span-1 flex items-center cursor-pointer hover:text-white select-none"
          onClick={() => handleSort('grade')}
        >
          Grade <SortIcon columnKey="grade" />
        </div>
        
        <div 
          className="col-span-3 flex items-center cursor-pointer hover:text-white select-none"
          onClick={() => handleSort('domain')}
        >
          Domain / URL <SortIcon columnKey="domain" />
        </div>
        
        <div 
          className={headerClass}
          onClick={() => handleSort('source')}
        >
          Source <SortIcon columnKey="source" />
        </div>
        
        <div 
          className={headerClass}
          onClick={() => handleSort('issues')}
        >
          Issues <SortIcon columnKey="issues" />
        </div>
        
        <div 
          className={headerClass}
          onClick={() => handleSort('time')}
        >
          Last Seen <SortIcon columnKey="time" />
        </div>
        
        <div className="col-span-2 text-right cursor-default">Actions</div>
      </div>

      {/* Rows */}
      {sortedTokens.map(token => (
        <div 
          key={token.id}
          onClick={() => onSelect(token.id)}
          className="grid grid-cols-12 items-center bg-gray-800 p-3 rounded border border-gray-700 hover:border-blue-500 cursor-pointer transition-all hover:bg-gray-750"
        >
          {/* Grade & Risk Indicator */}
          <div className="col-span-1">
            <div className={`w-8 h-8 rounded-full flex items-center justify-center font-bold text-sm ${
               token.riskScore.grade === 'A' ? 'bg-green-900 text-green-400' :
               token.riskScore.grade === 'F' ? 'bg-red-900 text-red-400' :
               'bg-yellow-900 text-yellow-400'
            }`}>
              {token.riskScore.grade}
            </div>
          </div>

          {/* Domain & JWE Badge */}
          <div className="col-span-3 min-w-0 pr-2">
            <div className="flex items-center gap-2">
               <div className="text-white font-medium truncate">{token.domain}</div>
               
               {/* JWE Indicator */}
               {token.tokenType === 'JWE' && (
                 <span className="flex items-center gap-1 bg-purple-900/50 text-purple-300 text-[10px] px-1.5 py-0.5 rounded border border-purple-700 whitespace-nowrap">
                   <Lock className="w-3 h-3" /> JWE
                 </span>
               )}
            </div>
            <div className="text-xs text-gray-500 truncate" title={token.url}>
              {token.url}
            </div>
          </div>

          {/* Source */}
          <div className="col-span-2">
             <span className="px-2 py-1 bg-gray-700 rounded text-xs text-gray-300 border border-gray-600">
               {token.source}
             </span>
          </div>

          {/* Issues Summary */}
          <div className="col-span-2 flex gap-1 flex-wrap">
            {token.riskScore.criticalCount > 0 && (
              <span className="text-red-400 text-xs font-bold bg-red-900/20 px-1 rounded">● {token.riskScore.criticalCount} Crit</span>
            )}
            {token.riskScore.highCount > 0 && (
              <span className="text-orange-400 text-xs font-bold bg-orange-900/20 px-1 rounded">● {token.riskScore.highCount} High</span>
            )}
            {token.riskScore.criticalCount === 0 && token.riskScore.highCount === 0 && (
              <span className="text-green-500 text-xs bg-green-900/20 px-2 py-0.5 rounded">Safe</span>
            )}
          </div>

          {/* Time */}
          <div className="col-span-2 text-xs text-gray-400 font-mono">
            {formatDate(token.timeline.lastSeen)}
          </div>

          {/* Actions */}
          <div className="col-span-2 flex justify-end gap-2">
             <button 
               onClick={(e) => { e.stopPropagation(); onDelete(token.id); }}
               className="p-1.5 hover:bg-red-900/50 hover:text-red-400 text-gray-500 rounded transition-colors"
               title="Delete Token"
             >
               🗑️
             </button>
             <span className="text-gray-500 flex items-center justify-center w-6 text-lg">›</span>
          </div>
        </div>
      ))}
    </div>
  );
};