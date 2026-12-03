import { useParams } from "react-router-dom";
import { JobDetail } from "@/features/jobs/job-detail";

export default function JobDetailPage() {
  const { jobId = "" } = useParams();
  return <JobDetail jobId={jobId} />;
}
