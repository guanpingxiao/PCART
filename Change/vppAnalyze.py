## @package vppAnalyze
#  Adapt API mapping and parameter-change facts for optional VPP analysis
#
#
#  Select a uniquely mapped target and relevant changed arguments, then pass the
#  original call and source context to VPPDetector assess. Only rejected arguments
#  enable existing repair operations; unavailable analysis retains PCART's
#  variadic-preservation behavior.
#  选择唯一映射目标和相关变更参数，将原始调用及源码上下文传给VPPDetector assess。
#  仅被拒绝的参数启用原有修复操作；分析不可用时保留PCART的可变参数处理规则。



import ast
import inspect
import json
import subprocess
from pathlib import Path
from Tool.tool import getParameter,resolveLibSourceCodePath,resolvePythonExecutable


## Read the target environment interpreter version without importing project code.
## 读取目标环境解释器版本，不导入项目代码。
#
#  @param targetEnv Target environment root.
#  @return Three-component Python version, or None if unavailable.
def _targetPythonVersion(targetEnv):
    try:
        executable=resolvePythonExecutable(targetEnv)
        command=[executable,'-c','import json,sys; print(json.dumps(list(sys.version_info[:3])))']
        result=subprocess.run(command,capture_output=True,text=True,encoding='utf-8',timeout=10,check=True)
        version=json.loads(result.stdout)
        if (isinstance(version,list) and len(version)==3
                and all(type(part) is int and part>=0 for part in version)):
            return tuple(version)
    except (OSError,subprocess.SubprocessError,ValueError):
        pass
    return None


## Get the signature of one mapped target
## 获取唯一映射目标的参数签名
#
#  @param targetMatch Target-version API mapping
#  @return Unique parameter signature, or None when unavailable or ambiguous
def _targetSignature(targetMatch):
    signature=targetMatch.get('match')
    if isinstance(signature,dict) and len(signature)==1:
        signatures=next(iter(signature.values()))
        if isinstance(signatures,list) and len(signatures)==1:
            signature=signatures[0]
        else:
            return None
    if isinstance(signature,str) and signature.startswith('('):
        return signature
    return None


## Locate one source implementation from existing mapping facts
## 根据现有映射事实定位唯一源码实现
#
#  @param root Resolved target-version library source directory
#  @param targetMatch API mapping with internalPath and qualifiedName
#  @return FunctionIdentity of the uniquely located source implementation
def _mappedTarget(root,targetMatch):
    from vppdetector import FunctionIdentity
    from vppdetector.source import module_name_for_path

    module=targetMatch.get('internalPath')
    qualified=targetMatch.get('qualifiedName')
    if not isinstance(qualified,str):
        raise ValueError('Mapping has no implementation location')
    if 'internalPath' in targetMatch and not isinstance(module,str):
        raise ValueError('Mapping has no implementation location')
    if not isinstance(module,str):
        parts=qualified.split('.')
        for split in range(len(parts)-1,0,-1):
            candidate='.'.join(parts[:split])
            if parts[0]!=root.name:
                break
            stem=root.parent.joinpath(*candidate.split('.'))
            paths=[path.resolve() for path in (stem.with_suffix('.py'),stem/'__init__.py')
                   if path.is_file()]
            if len(paths)==1:
                try:
                    paths[0].relative_to(root)
                except ValueError:
                    continue
                module=candidate
                break
    if not isinstance(module,str):
        raise ValueError('Mapping has no implementation location')
    parts=module.split('.')
    if parts[0]!=root.name:
        raise ValueError('Mapped module is outside the library source')
    for part in parts:
        if not part.isidentifier():
            raise ValueError('Mapped module is outside the library source')
    stem=root.parent.joinpath(*parts)
    candidates=[]
    for candidate in (stem.with_suffix('.py'),stem/'__init__.py'):
        path=candidate.resolve()
        try:
            path.relative_to(root)
        except ValueError:
            continue
        if path.is_file():
            candidates.append(path)
    if len(candidates)!=1:
        raise ValueError('Mapped source file is unavailable or ambiguous')
    path=candidates[0]
    module=module_name_for_path(path,(root.parent,))
    if not qualified.startswith(module+'.'):
        raise ValueError('Mapped file and qualified identity conflict')
    qualname=qualified[len(module)+1:]
    for part in qualname.split('.'):
        if not part.isidentifier():
            raise ValueError('Mapped callable has no source-level identity')
    return FunctionIdentity(module,qualname,path)


## Narrow static overloads to the exact target named by the current source mapping
## 将静态重载候选收窄到当前源码映射所指向的同名目标
#
#  @param currentMatch Existing current-version API mapping
#  @param targetMatch Existing target-version API mapping
#  @return Target mapping narrowed to one matching signature when unique
def assessmentTargetMatch(currentMatch,targetMatch):
    if not isinstance(currentMatch,dict) or not isinstance(targetMatch,dict):
        return targetMatch
    qualified=currentMatch.get('qualifiedName')
    candidates=targetMatch.get('match')
    if not isinstance(qualified,str) or not isinstance(candidates,dict):
        return targetMatch
    signatures=candidates.get(qualified)
    if not isinstance(signatures,list) or len(signatures)!=1 or not isinstance(signatures[0],str):
        return targetMatch
    selected=dict(targetMatch)
    selected['match']={qualified:list(signatures)}
    selected['qualifiedName']=qualified

    # Static candidates lack an implementation module; resolve it from the qualified name.
    # 静态候选不包含实现模块，由限定名和库根目录定位源码文件。
    selected.pop('internalPath',None)
    return selected


## Restore the call node's original coordinates before checking caller evidence
## 在核对调用者证据前恢复调用节点的原始源码坐标
#
#  @param callNode Original call expression before repair
#  @param sourceCallsite Callsite record with absolute path and source coordinates
#  @param sourceCache Optional run-local syntax cache; content is reread on lookup
#  @return Exactly matching source call, or the original expression
def _sourceCallExpression(callNode,sourceCallsite,*,sourceCache=None):
    fields=('lineno','col_offset','end_lineno','end_col_offset')
    if (not isinstance(sourceCallsite,dict)
            or not isinstance(sourceCallsite.get('file_path'),str)
            or not all(type(sourceCallsite.get(field)) is int for field in fields)):
        return callNode
    try:
        path=Path(sourceCallsite['file_path'])
        source=path.read_text(encoding='utf-8-sig')

        # Keep only the current caller AST; library contexts can still be reused across files.
        # 仅缓存当前调用方AST，库分析上下文仍可跨文件复用。
        sourcePath=str(path.resolve())
        cacheKey=('_vpp_source_call',)
        cached=None
        if sourceCache is not None:
            cached=sourceCache.get(cacheKey)
        if cached is not None and cached[0]==sourcePath and cached[1]==source:
            calls=cached[2]
        else:
            tree=ast.parse(source,filename=str(path))
            calls={}
            for node in ast.walk(tree):
                if isinstance(node,ast.Call):
                    position=tuple(getattr(node,field) for field in fields)
                    calls.setdefault(position,[]).append(node)
            if sourceCache is not None:
                sourceCache[cacheKey]=(sourcePath,source,calls)
    except (OSError,UnicodeError,SyntaxError):
        return callNode
    span=tuple(sourceCallsite[field] for field in fields)
    matches=calls.get(span,[])
    if (len(matches)!=1
            or ast.dump(matches[0],include_attributes=False)
            !=ast.dump(callNode,include_attributes=False)):
        return callNode
    return matches[0]


## Assess changed arguments for one unique, source-located repair candidate
## 对具有唯一源码位置的修复候选进行变更参数分析
#
#  Reuse source contexts within an unchanged run, but never cache call-specific
#  assessments. Missing dependencies or unsupported facts retain legacy behavior
#  在同一次源码不变的运行中复用分析上下文，不缓存具体调用的判断结果
#  依赖缺失或事实不足时保留原有处理逻辑
#
#  @param targetMatch Existing target-version API mapping
#  @param repairLst Existing (change dictionary, target signature) repair candidates
#  @param originalRoot Original call AST before value population and repair
#  @param targetEnv Target-version environment root
#  @param libName Configured library name
#  @param contextCache Optional source-context cache for this run
#  @param sourceCallsite Callsite record with absolute path and source coordinates
#  @param currentMatch Optional current-version mapping for selecting a static target
#  @return Rejected keyword names and old positional indexes; empty sets when unavailable
def assessVariadicArguments(targetMatch,repairLst,originalRoot,targetEnv,libName,*,contextCache=None,sourceCallsite=None,currentMatch=None):
    rejectedKeywords=set()
    rejectedPositions=set()

    # Require one mapped signature and one repair candidate to avoid mixing targets.
    # 要求唯一映射签名和修复候选，避免混用不同目标的判断结果。
    if targetMatch is None or not libName or len(repairLst)!=1:
        return rejectedKeywords,rejectedPositions
    targetMatch=assessmentTargetMatch(currentMatch,targetMatch)
    repairDict,targetPara=repairLst[0]
    signature=_targetSignature(targetMatch)
    if signature is None or signature!=targetPara:
        return rejectedKeywords,rejectedPositions
    signature=signature.split('->',1)[0].strip()
    parameters=[]
    if signature.startswith('(') and signature.endswith(')'):
        parameters=getParameter(signature[1:-1])
    hasArgs=False
    hasKwargs=False
    for para in parameters:
        if para.startswith('**'):
            hasKwargs=True
        elif para.startswith('*') and para!='*':
            hasArgs=True

    # A fixed target signature does not require variadic analysis.
    # 目标签名没有可变参数时不启动源码分析。
    if not hasArgs and not hasKwargs:
        return rejectedKeywords,rejectedPositions
    callNode=None
    if len(originalRoot.body)==1 and isinstance(originalRoot.body[0],ast.Expr):
        callNode=originalRoot.body[0].value
        if isinstance(callNode,ast.Await):
            callNode=callNode.value
    if not isinstance(callNode,ast.Call):
        return rejectedKeywords,rejectedPositions
    supplied=set()
    for para in callNode.keywords:
        if para.arg is not None:
            supplied.add(para.arg)

    # Old positional indexes are unreliable with explicit receivers or expanded arguments.
    # 显式接收者签名或展开实参不使用旧位置索引。
    positionAvailable=hasArgs
    for para in callNode.args:
        if isinstance(para,ast.Starred):
            positionAvailable=False
            break
    if parameters and parameters[0].split('=',1)[0].split(':',1)[0] in ('self','cls'):
        positionAvailable=False

    # Select supplied arguments with one operation: deletion or rename for **kwargs,
    # and deletion for *args. Keep the original change dictionary intact.
    # 仅选择已传入且只有一个操作的参数：**kwargs对应删除或改名，*args仅对应删除。
    # 保留原变更字典。
    changedArguments=[]
    for (name,position),opDict in repairDict.items():
        if len(opDict)!=1:
            continue
        if name in supplied:
            if hasKwargs:
                if 'delete' in opDict:
                    changedArguments.append((name,'delete',None,None))
                elif 'rename' in opDict:
                    changedArguments.append((name,'rename',opDict['rename'],None))
        elif positionAvailable and 0<=position<len(callNode.args) and 'delete' in opDict:
            changedArguments.append((name,'delete',None,position))
    if not changedArguments:
        return rejectedKeywords,rejectedPositions

    # Load the optional analyzer and locate target source only for relevant changes.
    # 仅在存在相关变更时加载可选分析依赖并定位目标源码。
    try:
        from vppdetector import AnalysisContext,CallContext,ParameterChange,ParameterState,SourceContext,SourceSpan,assess_change

        root=Path(resolveLibSourceCodePath(targetEnv,libName)).resolve()
        identity=_mappedTarget(root,targetMatch)
        if contextCache is None:
            cache={}
        else:
            cache=contextCache
        importRoots=(root.parent,root.parent.parent)
        # Probe each target environment once per shared cache.
        # 每个共享缓存对同一目标环境只探测一次。
        versionKey=('target_python_version',str(Path(targetEnv).resolve()))
        if versionKey not in cache:
            cache[versionKey]=_targetPythonVersion(targetEnv)
        targetPythonVersion=cache[versionKey]

        # Each API has its own dependency closure, even when APIs share a source file.
        # 上下文按API构建依赖闭包，同文件的不同API不能共用该上下文。
        cacheKey=(str(root),identity.module,identity.qualname,str(identity.file_path),identity.lineno,
                  tuple(str(path) for path in importRoots),targetPythonVersion)
        context=cache.get(cacheKey)
        if context is not None:
            try:
                context.adapter.validate_source()
            except ValueError:

                # Discard stale syntax and facts when the source changes during a run.
                # 运行期间源码发生变化时，丢弃过期的语法树和事实。
                cache.pop(cacheKey,None)
                context=None
        if context is None:
            sourceOptions={}
            # Older VPPDetector releases do not accept a target Python version.
            # 旧版VPPDetector不接受目标Python版本参数。
            if 'target_python_version' in inspect.signature(SourceContext).parameters:
                sourceOptions['target_python_version']=targetPythonVersion
            context=AnalysisContext.for_api(SourceContext(root,importRoots,**sourceOptions),identity)
            cache[cacheKey]=context
        call_context=callNode
        if isinstance(sourceCallsite,dict):
            fields=('lineno','col_offset','end_lineno','end_col_offset')
            if (isinstance(sourceCallsite.get('file_path'),str)
                    and all(type(sourceCallsite.get(field)) is int for field in fields)):
                source_call=_sourceCallExpression(callNode,sourceCallsite,sourceCache=cache)
                # Resolve caller-relative paths against PCART's actual execution directory.
                # 使用PCART实际运行目录解析调用方相对路径。
                call_context=CallContext(source_call,callsite=SourceSpan(
                    sourceCallsite['file_path'],*(sourceCallsite[field] for field in fields)),
                    execution_directory=sourceCallsite.get('execution_directory'))
        for name,kind,newName,position in changedArguments:
            change=ParameterChange(kind,name,newName,old_position=position)

            # Assess the original call and literals; populated expressions are for validation.
            # 使用原调用AST及原字面量评估；补值表达式仅供运行验证。
            assessment=assess_change(context.index.source,identity,change,call_context,context=context)

            # Only REJECTED arguments override the existing variadic repair rules.
            # 仅REJECTED参数覆盖原有可变参数修复规则。
            if assessment.state is ParameterState.REJECTED:
                if position is None:
                    rejectedKeywords.add(name)
                else:
                    rejectedPositions.add(position)
        return rejectedKeywords,rejectedPositions
    except Exception:

        # Preserve the existing repair flow when dependencies, source or analysis fail.
        # 依赖缺失、源码不可用或分析失败时沿用原有修复流程。
        return set(),set()
