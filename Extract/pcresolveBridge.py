## @package pcresolveBridge
#  Bridge PCResolve analysis results into PCART CallsiteRecord format
#
#
#  Converts PCResolve's cross-file ProjectAnalysis output into PCART's
#  CallsiteRecord dictionaries, matching the return format of
#  Extract/getCall.getCallFunction(). Supports import name filtering,
#  two-layer caching (raw analysis + per-lib lookup), and graceful
#  degradation when PCResolve is not installed.
#  将PCResolve的跨文件ProjectAnalysis结果转换为PCART的CallsiteRecord字典，
#  匹配Extract/getCall.getCallFunction()的返回格式。支持顶层导入名称过滤、
#  双层缓存（原始分析+按库查找），以及PCResolve未安装时的静默降级。

try:
    from pcresolve import analyze_project as _pcresolveAnalyze
except ImportError:
    _pcresolveAnalyze = None

_analysisCache = {}
_lookupCache = {}


## Build a CallsiteRecord lookup table from PCResolve analysis
## 从PCResolve分析结果构建CallsiteRecord查找表
#
#  Runs pcresolve.analyze_project() once per project,
#  filters results to calls matching the target library, and converts
#  each ApiCall into a CallsiteRecord dict sorted by source position.
#  Results are cached at module level for the lifetime of the process.
#  每个项目只运行一次pcresolve.analyze_project()，
#  过滤匹配目标库的调用，将每个ApiCall转换为按源码位置排序的
#  CallsiteRecord字典。结果在模块级别缓存，进程生命周期内有效。
#
#  @param projPath Absolute path to the project root
#  @param importNames Top-level import names provided by the distribution
#  @return Dict of {filePath: {callId: CallsiteRecord_dict}}.
#          Analyzed files remain present even when no calls match.
def buildCallsiteLookup(projPath, importNames):
    global _analysisCache, _lookupCache
    # 排除 PCResolve 内部分类，不修改预处理共用的集合。
    importNames = importNames - {'local', 'unknown', 'python'}
    cacheKey = (projPath, tuple(sorted(importNames)))
    if cacheKey in _lookupCache:
        return _lookupCache[cacheKey]

    if _pcresolveAnalyze is None:
        _lookupCache[cacheKey] = {}
        return _lookupCache[cacheKey]

    # Only the filtered lookup depends on the import names.
    if projPath in _analysisCache:
        result = _analysisCache[projPath]
    else:
        try:
            result = _pcresolveAnalyze(projPath)
        except Exception:
            _analysisCache[projPath] = None
            _lookupCache[cacheKey] = {}
            return _lookupCache[cacheKey]
        _analysisCache[projPath] = result

    if result is None:
        _lookupCache[cacheKey] = {}
        return _lookupCache[cacheKey]

    # Seed empty entries for every file PCResolve analyzed, so that
    # "0 target calls" is distinguishable from "not analyzed" in
    # getCallFunction — avoids falling back to the old extractor for
    # files that PCResolve already determined have no target library calls.
    # 为所有已分析的文件初始化空记录，"0调用"与"未分析"可由getCallFunction
    # 区分——避免对PCResolve已判无目标库调用的文件回退到旧提取器。
    lookup = {}
    for fileResult in result.files:
        lookup[fileResult.file_path] = {}

    for call in result.all_api_calls:
        constructor = None
        decorators = getattr(call, 'decorated_by', None) or ()
        matched = call.top_library in importNames or not importNames.isdisjoint(decorators)

        # 本地子类未覆盖构造方法时，使用 PCResolve 解析的基类路径。
        if not matched and call.top_library == 'local':
            base = getattr(call, 'constructor_base', '') or ''
            if base.partition('.')[0] in importNames:
                constructor = base
                matched = True

        # 仅在来源未确定时检查候选库。
        if not matched and call.top_library == 'unknown':
            alternatives = getattr(call, 'alternatives', None) or ()
            matched = not importNames.isdisjoint(alternatives)

        if not matched:
            continue

        record = _convertApiCall(call, projPath, constructor)
        key = call.file_path
        if key not in lookup:
            lookup[key] = {}
        lookup[key][record['id']] = record

    # Sort by source position within each file, matching getCallFunction ordering
    # 在每个文件内按源码位置排序，与getCallFunction排序一致
    for filePath in lookup:
        lookup[filePath] = dict(sorted(lookup[filePath].items(),key=lambda kv: (kv[1]['lineno'], kv[1]['col_offset'])))

    _lookupCache[cacheKey] = lookup
    return lookup



## Clear the module-level lookup cache
## 清除模块级查找缓存
#
#  Exposed for testing. After calling _resetCache(), the next call to
#  buildCallsiteLookup() will re-run analyze_project() instead of
#  returning the cached result.
#  供测试使用。调用_resetCache()后，下一次调用buildCallsiteLookup()
#  将重新运行analyze_project()，而不是返回缓存结果。
def _resetCache():
    global _analysisCache, _lookupCache
    _analysisCache = {}
    _lookupCache = {}



## Convert a single PCResolve ApiCall to a CallsiteRecord dict
## 将一个PCResolve ApiCall转换为CallsiteRecord字典
#
#  Maps ApiCall fields to CallsiteRecord fields:
#    expression -> call_text
#    resolved_func(parameters) -> format_api
#    lineno/col_offset/end_lineno/end_col_offset -> source location
#    file_path + projPath -> rel_path
#  将ApiCall字段映射到CallsiteRecord字段：
#    expression -> call_text
#    resolved_func(parameters) -> format_api
#    lineno/col_offset/end_lineno/end_col_offset -> 源码位置
#    file_path + projPath -> rel_path
#
#  @param callObj pcresolve.ApiCall object
#  @param projPath Absolute project root path for rel_path calculation
#  @param constructor Inherited base path used only for static matching
#  @return Dict matching CallsiteRecord.toDict() format
def _convertApiCall(callObj, projPath, constructor=None):
    from Tool.callsite import makeCallsiteRecord

    resolved = constructor or callObj.resolved_func or callObj.func_name or ''

    return makeCallsiteRecord(file_path=callObj.file_path,call_text=callObj.expression,format_api=f"{resolved}({callObj.parameters})" if resolved else callObj.expression,parameters=callObj.parameters,lineno=callObj.lineno,col_offset=callObj.col_offset,end_lineno=callObj.end_lineno or None,end_col_offset=callObj.end_col_offset or None,proj_path=projPath)
