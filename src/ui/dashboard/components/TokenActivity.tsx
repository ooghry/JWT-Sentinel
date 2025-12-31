import { useState, useMemo } from 'react';
import { formatDate, downloadFile, parseSmartDate } from '../../../shared/utils';
import { ITokenTimeline } from '../../../shared/types';
import { Download, AlertCircle } from 'lucide-react'; // فرض بر نصب بودن lucide-react طبق فایل‌های قبلی

export const TokenActivity = ({ timeline }: { timeline: ITokenTimeline }) => {
  const [startDateStr, setStartDateStr] = useState('');
  const [endDateStr, setEndDateStr] = useState('');
  const [parseError, setParseError] = useState<string | null>(null);

  // منطق فیلتر کردن
  const filteredHistory = useMemo(() => {
    let history = timeline.urlHistory || [];
    
    // مرتب‌سازی نزولی (جدیدترین اول)
    history = [...history].sort((a, b) => b.timestamp - a.timestamp);

    const startTs = parseSmartDate(startDateStr);
    const endTs = parseSmartDate(endDateStr);

    if (startTs || endTs) {
      history = history.filter(item => {
        if (startTs && item.timestamp < startTs) return false;
        if (endTs && item.timestamp > endTs) return false;
        return true;
      });
    }

    return history;
  }, [timeline.urlHistory, startDateStr, endDateStr]);

  // منطق اکسپورت
  const handleExport = () => {
    if (filteredHistory.length === 0) return;

    const headers = ['Timestamp', 'Date String', 'URL', 'Source'];
    const rows = filteredHistory.map(h => [
      h.timestamp,
      `"${formatDate(h.timestamp)}"`, // کوتیشن برای جلوگیری از تداخل کاما در CSV
      `"${h.url}"`,
      h.source
    ].join(','));

    const csvContent = [headers.join(','), ...rows].join('\n');
    const filename = `activity_export_${new Date().getTime()}.csv`;
    
    downloadFile(csvContent, filename, 'text/csv');
  };

  // چک کردن اعتبار تاریخ برای نمایش خطا به کاربر
  const handleInputChange = (setter: (val: string) => void, val: string) => {
    setter(val);
    if (val && parseSmartDate(val) === null) {
        setParseError(`Invalid date format: "${val}"`);
    } else {
        setParseError(null);
    }
  };

  if (!timeline.urlHistory?.length) {
    return <div className="text-gray-500 p-4 text-center">No URL activity recorded.</div>;
  }

  return (
    <div className="space-y-4 h-full flex flex-col">
      
      {/* نوار ابزار فیلتر و اکسپورت */}
      <div className="bg-gray-800 p-3 rounded border border-gray-700 flex flex-col gap-3">
        <div className="flex items-end gap-2 text-sm">
          <div className="flex-1">
            <label className="block text-gray-500 text-xs mb-1">Start Date (Paste here)</label>
            <input 
              type="text" 
              placeholder="e.g. Dec 31, 2025, 11:29:03 PM"
              className="w-full bg-gray-900 border border-gray-600 rounded px-2 py-1.5 text-white focus:border-blue-500 outline-none placeholder-gray-600"
              value={startDateStr}
              onChange={(e) => handleInputChange(setStartDateStr, e.target.value)}
            />
          </div>
          <div className="flex-1">
            <label className="block text-gray-500 text-xs mb-1">End Date</label>
            <input 
              type="text" 
              placeholder="e.g. Jan 1, 2026, 10:00:00 AM"
              className="w-full bg-gray-900 border border-gray-600 rounded px-2 py-1.5 text-white focus:border-blue-500 outline-none placeholder-gray-600"
              value={endDateStr}
              onChange={(e) => handleInputChange(setEndDateStr, e.target.value)}
            />
          </div>
          <button 
            onClick={handleExport}
            disabled={filteredHistory.length === 0}
            className="flex items-center gap-2 bg-blue-600 hover:bg-blue-700 disabled:bg-gray-700 disabled:text-gray-500 text-white px-4 py-1.5 rounded transition-colors h-[34px]"
          >
            <Download size={14} />
            <span>Export CSV</span>
          </button>
        </div>

        {/* نمایش خطا یا وضعیت */}
        <div className="flex justify-between items-center text-xs">
          <div className="text-gray-400">
             Showing <b>{filteredHistory.length}</b> events
          </div>
          {parseError && (
             <div className="text-red-400 flex items-center gap-1">
                <AlertCircle size={12} /> {parseError}
             </div>
          )}
        </div>
      </div>

      {/* لیست رویدادها */}
      <div className="flex-1 overflow-auto space-y-2 pr-1">
        {filteredHistory.map((e, i) => (
          <div
            key={i}
            className="bg-gray-800 border border-gray-700 rounded p-3 text-sm hover:border-gray-500 transition-colors group"
          >
            <div className="flex justify-between items-start">
              <span className="text-blue-400 break-all font-mono text-xs">{e.url}</span>
              <span className="text-xs text-gray-400 whitespace-nowrap ml-4 bg-gray-900 px-2 py-1 rounded">
                {formatDate(e.timestamp)}
              </span>
            </div>
            <div className="flex justify-between items-center mt-2">
              <span className="text-xs text-gray-500 bg-gray-700/50 px-1.5 py-0.5 rounded border border-gray-700">
                Src: {e.source}
              </span>
              {/* دکمه کپی سریع تاریخ برای راحتی کاربر */}
              <button 
                onClick={() => {
                   navigator.clipboard.writeText(formatDate(e.timestamp));
                   // Optional: Toast feedback
                }}
                className="text-[10px] text-gray-600 hover:text-white opacity-0 group-hover:opacity-100 transition-opacity"
              >
                Copy Date
              </button>
            </div>
          </div>
        ))}

        {filteredHistory.length === 0 && (
           <div className="text-center py-8 text-gray-500 border border-dashed border-gray-700 rounded">
              No events found in this date range.
           </div>
        )}
      </div>
    </div>
  );
};