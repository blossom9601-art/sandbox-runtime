// Compatibility transports cannot express a versioned user or device grant.
// Check the unmodified request, before an old validator can drop constraints.
export function compatibilityConflict(document) {
  const specs=[document,document?.intent,document?.resource,document?.effective,
    document?.spec,document?.workloadAdmission?.workloadIr?.effective];
  for(const spec of specs.flatMap(value=>[value,value?.intent,value?.resource])){
    for(const value of [spec,spec?.security,spec?.resources,spec?.advanced]){
      if(!value || typeof value!=='object')continue;
      if(['runtimeMode','selectedMode','effectiveMode'].some(key=>Object.hasOwn(value,key)) ||
          value.rootless===true || ['rootless-service-v1','rootless-interactive-v1'].includes(value.isolationProfile) ||
          Array.isArray(value.requiredFeatures) && value.requiredFeatures.some(f=>['rootless-service-v1','rootful-approval-v1'].includes(f)))
        return 'NATIVE_PROFILE_EXECUTOR_REQUIRED';
      if(Object.hasOwn(value,'gpu') &&
         !(value.gpu?.required===false && Object.keys(value.gpu).length===1) ||
         Array.isArray(value.requiredFeatures) && value.requiredFeatures.includes('nvidia-cdi-exclusive-v1'))
        return 'GPU_RESERVATION_REQUIRED';
    }
  }
  return null;
}

export function compatibilityReason(code){
  return code==='GPU_RESERVATION_REQUIRED' ?
    'Choose a GPU-aware execution service with an authenticated device reservation.' :
    'Use the profile-aware execution service. This driver cannot enforce an explicit mode.';
}
