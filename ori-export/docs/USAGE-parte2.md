result = service.export(...)          # mode == "async"
job = service.jobs.wait(result.job_id)
download = service.download(result.job_id, result.download_token, actor)
open(job.filename, "wb").write(download.content)