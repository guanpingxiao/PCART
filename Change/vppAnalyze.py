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
import os
import subprocess
from pathlib import Path
from Tool.tool import getAst,getParameter,resolveLibSourceCodePath,resolvePythonExecutable


# 同一工作进程和工作区复用源码上下文，不缓存实参的评估结果。
_contextCache={}
_sourceFields=('lineno','col_offset','end_lineno','end_col_offset')


## Read the target environment interpreter version without importing project code.
## 读取目标环境解释器版本，不导入项目代码。
#
#  @param targetEnv Virtual environment of the target version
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
#  @param targetMatch Matching result from the target version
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
#  @param targetMatch Matching result from the target version
#  @return FunctionIdentity of the uniquely located source implementation
def _mappedTarget(root,targetMatch):
    from vppdetector import FunctionIdentity
    from vppdetector.source import module_name_for_path

    module=targetMatch.get('internalPath')
    qualified=targetMatch.get('qualifiedName')
    if (not isinstance(qualified,str)
            or ('internalPath' in targetMatch and not isinstance(module,str))):
        raise ValueError('Mapping has no implementation location')

    if module is not None:
        # 已明确实现模块，只接受库目录内的唯一源码文件。
        parts=module.split('.')
        if parts[0]!=root.name or not all(part.isidentifier() for part in parts):
            raise ValueError('Mapped module is outside the library source')

        stem=root.parent.joinpath(*parts)
        candidates=(stem.with_suffix('.py'),stem/'__init__.py')
        resolved=(candidate.resolve() for candidate in candidates)
        paths=[path for path in resolved if path.is_relative_to(root) and path.is_file()]
        if len(paths)!=1:
            raise ValueError('Mapped source file is unavailable or ambiguous')

    else:
        # 未提供实现模块，从限定名中去掉函数名，逐级查找模块。
        parts=qualified.split('.')[:-1]
        if not parts or parts[0]!=root.name:
            raise ValueError('Mapping has no implementation location')

        while parts:
            stem=root.parent.joinpath(*parts)
            candidates=(stem.with_suffix('.py'),stem/'__init__.py')
            paths=[candidate.resolve() for candidate in candidates if candidate.is_file()]
            if len(paths)==1 and paths[0].is_relative_to(root):
                break
            parts.pop()
        else:
            raise ValueError('Mapping has no implementation location')

        if not all(part.isidentifier() for part in parts):
            raise ValueError('Mapped module is outside the library source')

    # 根据实际源码路径确定模块名，统一处理包初始化文件。
    path=paths[0]
    module=module_name_for_path(path,(root.parent,))
    if not qualified.startswith(module+'.'):
        raise ValueError('Mapped file and qualified identity conflict')
    qualname=qualified[len(module)+1:]
    if not all(part.isidentifier() for part in qualname.split('.')):
        raise ValueError('Mapped callable has no source-level identity')
    return FunctionIdentity(module,qualname,path)


## Narrow static overloads to the exact target named by the current source mapping
## 将静态重载候选收窄到当前源码映射所指向的同名目标
#
#  @param currentMatch Matching result from the current version
#  @param targetMatch Matching result from the target version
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
#  @param filePath The source file path
#  @param span Validated start and end coordinates of the call
#  @param sourceCache Run-local syntax cache; content is reread on lookup
#  @return Exactly matching source call, or the original expression
def _sourceCallExpression(callNode,filePath,span,sourceCache):
    try:
        path=Path(filePath)
        source=path.read_text(encoding='utf-8-sig')

        # Keep only the current caller AST; library contexts can still be reused across files.
        # 仅缓存当前调用方AST，库分析上下文仍可跨文件复用。
        sourcePath=str(path.resolve())
        cacheKey=('_vpp_source_call',)
        cached=sourceCache.get(cacheKey)
        if cached is not None and cached[0]==sourcePath and cached[1]==source:
            calls=cached[2]
        else:
            tree=ast.parse(source,filename=str(path))
            calls={}
            for node in ast.walk(tree):
                if isinstance(node,ast.Call):
                    position=tuple(getattr(node,field) for field in _sourceFields)
                    calls.setdefault(position,[]).append(node)
            sourceCache[cacheKey]=(sourcePath,source,calls)
    except (OSError,UnicodeError,SyntaxError):
        return callNode

    # 仅在源码坐标唯一匹配且调用表达式一致时恢复原始节点。
    matches=calls.get(span,[])
    if len(matches)==1 and ast.dump(matches[0])==ast.dump(callNode):
        return matches[0]
    return callNode


## Assess changed arguments for one unique, source-located repair candidate
## 对具有唯一源码位置的修复候选进行变更参数分析
#
#  Reuse source contexts within an unchanged run, but never cache call-specific
#  assessments. Missing dependencies or unsupported facts retain legacy behavior
#  在同一次源码不变的运行中复用分析上下文，不缓存具体调用的判断结果
#  依赖缺失或事实不足时保留原有处理逻辑
#
#  @param currentMatch Matching result from the current version
#  @param targetMatch Matching result from the target version
#  @param repairLst List of repair candidates (repairDict, targetPara)
#  @param sourceCallsite Structured callsite record with original call text and source span
#  @param libName The configured public library name
#  @param runtimePaths Runtime artifact paths for the current PCART workspace
#  @return Rejected old positional indexes and keyword names, in that order
def assessVariadicArguments(currentMatch,targetMatch,repairLst,sourceCallsite,*,libName,runtimePaths):
    skipPositions=set()
    skipKeywords=set()

    # Require one mapped signature and one repair candidate to avoid mixing targets.
    # 要求唯一映射签名和修复候选，避免混用不同目标的判断结果。
    if not targetMatch or not libName or not repairLst or len(repairLst)!=1 or not sourceCallsite:
        return skipPositions,skipKeywords

    # 静态映射有多个候选时，按当前版本的限定名选取唯一签名，并与修复候选核对
    targetMatch=assessmentTargetMatch(currentMatch,targetMatch)
    repairDict,targetPara=repairLst[0]
    signature=_targetSignature(targetMatch)
    if signature is None or signature!=targetPara:
        return skipPositions,skipKeywords

    # 从目标签名中识别两类可变参数，单独的*只是仅限关键字参数的分隔符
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

    # 仅在可变参数可能保留被删除或改名的实参时解析原调用。
    if not hasArgs and not hasKwargs:
        return skipPositions,skipKeywords
    if not any(len(ops)==1 and ('delete' in ops or (hasKwargs and 'rename' in ops))
               for ops in repairDict.values()):
        return skipPositions,skipKeywords

    # 补值会替换实参表达式，分析时需要保留原始调用中的字面量和传参方式
    originalRoot=getAst(sourceCallsite['call_text'],1)
    if len(originalRoot.body)!=1 or not isinstance(originalRoot.body[0],ast.Expr):
        return skipPositions,skipKeywords

    callNode=originalRoot.body[0].value
    if isinstance(callNode,ast.Await):
        callNode=callNode.value
    if not isinstance(callNode,ast.Call):
        return skipPositions,skipKeywords

    supplied={para.arg for para in callNode.keywords if para.arg is not None}

    # Old positional indexes are unreliable with explicit receivers or expanded arguments.
    # 显式接收者签名或展开实参不使用旧位置索引。
    positionAvailable=hasArgs and not any(isinstance(para,ast.Starred) for para in callNode.args)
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
            # 显式关键字不能再按同一旧位置的实参处理。
            if not hasKwargs:
                continue
            if 'delete' in opDict:
                changedArguments.append((name,'delete',None,None))
            elif 'rename' in opDict:
                changedArguments.append((name,'rename',opDict['rename'],None))
        elif positionAvailable and 0<=position<len(callNode.args) and 'delete' in opDict:
            changedArguments.append((name,'delete',None,position))
    if not changedArguments:
        return skipPositions,skipKeywords

    # Load the optional analyzer and locate target source only for relevant changes.
    # 仅在存在相关变更时加载可选分析依赖并定位目标源码。
    try:
        from vppdetector import AnalysisContext,CallContext,ParameterChange,ParameterState,SourceContext,SourceSpan,assess_change

        targetEnv=runtimePaths['target_env']
        root=Path(resolveLibSourceCodePath(targetEnv,libName)).resolve()
        identity=_mappedTarget(root,targetMatch)

        # 仅在同一进程和工作区内复用源码上下文，避免不同运行任务共享缓存
        workspace=runtimePaths.get('workspace_root')
        if workspace:
            cache=_contextCache
            scope=(os.getpid(),workspace)
            if cache.get('scope')!=scope:
                cache.clear()
                cache['scope']=scope
        else:
            cache={}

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

        # 源码位置完整时，提供调用方上下文，供分析器追踪实参来源
        callContext=callNode
        filePath=sourceCallsite.get('file_path')
        span=tuple(sourceCallsite.get(field) for field in _sourceFields)
        if isinstance(filePath,str) and all(type(value) is int for value in span):
            sourceCall=_sourceCallExpression(callNode,filePath,span,cache)
            callsite=SourceSpan(filePath,*span)

            # Resolve caller-relative paths against PCART's actual execution directory.
            # 使用PCART实际运行目录解析调用方相对路径。
            callContext=CallContext(sourceCall,callsite=callsite,execution_directory=runtimePaths.get('run_cwd'))

        for name,kind,newName,position in changedArguments:
            change=ParameterChange(kind,name,newName,old_position=position)

            # Assess the original call and literals; populated expressions are for validation.
            # 使用原调用AST及原字面量评估；补值表达式仅供运行验证。
            assessment=assess_change(context.index.source,identity,change,callContext,context=context)

            # Only REJECTED arguments override the existing variadic repair rules.
            # 仅REJECTED参数覆盖原有可变参数修复规则。
            if assessment.state is not ParameterState.REJECTED:
                continue

            if position is None:
                skipKeywords.add(name)
            else:
                skipPositions.add(position)

        return skipPositions,skipKeywords
    except Exception:
        # Discard partial results if dependencies, source lookup or analysis fail.
        # 依赖缺失、源码不可用或分析中途失败时，丢弃本次调用的全部评估结果
        return set(),set()
